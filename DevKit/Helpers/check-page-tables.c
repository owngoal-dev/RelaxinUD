/* Tests how libjailbreak's util.c takes page tables from its own address space. See check-kernel-info.py.
 *
 * XNU owns the donor range until it is given back. From then on another thread can get the same addresses, so
 * the mock treats a range that is given back while its tables are still attached as the race it is. */
#define vm_map test_vm_map
#define vm_protect test_vm_protect
#define vm_deallocate test_vm_deallocate
#include "util.c"
#undef vm_map
#undef vm_protect
#undef vm_deallocate

#define PAGE 0x4000ULL
#define DONOR_BASE 0x100000000ULL
#define PARENT_TABLE_PA 0x900000000ULL
#define LEAF_TABLE_PA 0x910000000ULL
#define REFCOUNT_PA 0x920000000ULL
#define SELF_PMAP 0xffffffdc00001000ULL

struct system_info gSystemInfo;

static struct {
    uint64_t parentEntry;
    uint64_t leafEntry;
    uint16_t refcount;
} gTables[PAGE_TABLE_ALLOCATION_BATCH_CAPACITY];

static void *gRange;
static size_t gRangeSize;
static bool gReserved, gProtectFails, gProtectKeepsPages;
static int gRaces, gFailures;

static void unmap_pages(void) {
    for (size_t index = 0; index < PAGE_TABLE_ALLOCATION_BATCH_CAPACITY; index++) {
        if ((gTables[index].parentEntry & ARM_TTE_VALID) && (gTables[index].leafEntry & ARM_TTE_VALID)) {
            gTables[index].leafEntry = 0;
            gTables[index].refcount--;
        }
    }
}

kern_return_t test_vm_map(vm_map_t task,
                          vm_address_t *address,
                          vm_size_t size,
                          vm_address_t mask,
                          int flags,
                          mem_entry_name_port_t object,
                          vm_offset_t offset,
                          boolean_t copy,
                          vm_prot_t current,
                          vm_prot_t maximum,
                          vm_inherit_t inheritance) {
    (void)task, (void)mask, (void)flags, (void)object, (void)offset, (void)copy;
    (void)current, (void)maximum, (void)inheritance;
    gRange = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (gRange == MAP_FAILED)
        return KERN_NO_SPACE;
    gRangeSize = size;
    gReserved = true;
    for (size_t index = 0; index < size / L2_BLOCK_SIZE; index++) {
        gTables[index].parentEntry = (LEAF_TABLE_PA + index * PAGE) | ARM_TTE_VALID | ARM_TTE_TYPE_TABLE;
        gTables[index].leafEntry = ARM_TTE_VALID;
        gTables[index].refcount = 1;
    }
    *address = (vm_address_t)gRange;
    return KERN_SUCCESS;
}

kern_return_t test_vm_protect(vm_map_t task,
                              vm_address_t address,
                              vm_size_t size,
                              boolean_t maximum,
                              vm_prot_t protection) {
    (void)task, (void)maximum;
    if (address != (vm_address_t)gRange || size != gRangeSize || protection != VM_PROT_NONE || gProtectFails)
        return KERN_INVALID_ARGUMENT;
    if (!gProtectKeepsPages)
        unmap_pages();
    return KERN_SUCCESS;
}

kern_return_t test_vm_deallocate(vm_map_t task, vm_address_t address, vm_size_t size) {
    (void)task;
    if (address != (vm_address_t)gRange || size != gRangeSize || !gReserved)
        return KERN_INVALID_ADDRESS;
    unmap_pages();
    gReserved = false;
    /* Another thread gets the range here. Tables that somebody else is about to take must not be reachable. */
    for (size_t index = 0; index < gRangeSize / L2_BLOCK_SIZE; index++) {
        if ((gTables[index].parentEntry & ARM_TTE_VALID) && gTables[index].refcount != 0)
            gRaces++;
    }
    munmap(gRange, gRangeSize);
    return KERN_SUCCESS;
}

static size_t table_index(uint64_t pa, uint64_t base, uint64_t stride) {
    size_t index = (size_t)((pa - base) / stride);
    if (pa < base || index >= PAGE_TABLE_ALLOCATION_BATCH_CAPACITY)
        abort();
    return index;
}

uint64_t vtophys_lvl(uint64_t ttep, uint64_t va, uint64_t *level, uint64_t *entryPA) {
    (void)ttep, (void)level;
    size_t index = (size_t)((va - (uint64_t)(uintptr_t)gRange) / L2_BLOCK_SIZE);
    *entryPA = PARENT_TABLE_PA + index * sizeof(uint64_t);
    return LEAF_TABLE_PA + index * PAGE;
}

int physread64_checked(uint64_t pa, uint64_t *value) {
    *value = gTables[table_index(pa, LEAF_TABLE_PA, PAGE)].leafEntry;
    return 0;
}

uint16_t physread16(uint64_t pa) {
    return gTables[table_index(pa, REFCOUNT_PA, PAGE)].refcount;
}

int physwrite16(uint64_t pa, uint16_t value) {
    gTables[table_index(pa, REFCOUNT_PA, PAGE)].refcount = value;
    return 0;
}

int physwrite64(uint64_t pa, uint64_t value) {
    gTables[table_index(pa, PARENT_TABLE_PA, sizeof(uint64_t))].parentEntry = value;
    return 0;
}

int physaccess_mapped(uint64_t pa, uint64_t size, kernel_map_accessor accessor) {
    (void)size;
    accessor(&gTables[table_index(pa, REFCOUNT_PA, PAGE)].refcount);
    return 0;
}

uint64_t get_vm_real_kernel_page_size(void) {
    return PAGE;
}

uint64_t get_vm_real_kernel_page_shift(void) {
    return 14;
}

uint64_t get_l2_block_size(void) {
    return PAGE * (PAGE / sizeof(uint64_t));
}

uint64_t get_l2_block_mask(void) {
    return get_l2_block_size() - 1;
}

void JBLogErrorFunction(const char *format, ...) {
    (void)format;
}

uint8_t kread8(uint64_t address) {
    (void)address;
    return 0;
}

uint64_t kread_ptr(uint64_t address) {
    (void)address;
    return SELF_PMAP;
}

uint64_t proc_find(pid_t pid) {
    (void)pid;
    return SELF_PMAP;
}

uint64_t proc_task(uint64_t proc) {
    return proc;
}

int proc_rele(uint64_t proc) {
    (void)proc;
    return 0;
}

/* The refcount of a table is found through its descriptor. The mock keeps the page's index in each address. */
uint64_t pa_index(uint64_t pa) {
    return table_index(pa, LEAF_TABLE_PA, PAGE);
}

uint64_t pai_to_pvh(uint64_t index) {
    return index + 1;
}

uint64_t pvh_ptd(uint64_t pvh) {
    return pvh * PAGE;
}

uint64_t kread64(uint64_t address) {
    return address < PAGE * (PAGE_TABLE_ALLOCATION_BATCH_CAPACITY + 1) ? address & ~(PAGE - 1) : DONOR_BASE;
}

uint64_t kvtophys(uint64_t address) {
    return REFCOUNT_PA + address - PAGE;
}

static void check(bool passed, const char *what) {
    if (passed)
        return;
    fprintf(stderr, "error: page tables: %s\n", what);
    gFailures++;
}

static size_t take(size_t count, uint64_t *tables) {
    const struct pagetable_context context = {0};
    memset(gTables, 0, sizeof(gTables));
    gRaces = 0;
    return alloc_page_tables_unassigned(&context, count, tables);
}

int main(void) {
    static const size_t counts[] = {1, 2, PAGE_TABLE_ALLOCATION_BATCH_CAPACITY};
    for (size_t round = 0; round < sizeof(counts) / sizeof(counts[0]); round++) {
        uint64_t tables[PAGE_TABLE_ALLOCATION_BATCH_CAPACITY] = {0};
        check(take(counts[round], tables) == counts[round], "a batch is not taken");
        check(gRaces == 0, "the range goes back while its tables are still attached");
        check(!gReserved, "the range is not given back");
        for (size_t index = 0; index < counts[round]; index++) {
            check(tables[index] == LEAF_TABLE_PA + index * PAGE, "another table is returned");
            check(gTables[index].parentEntry == 0, "a table stays attached");
            check(gTables[index].leafEntry == 0, "a donor page stays mapped");
            check(gTables[index].refcount == 0, "a table keeps its references");
        }
    }

    for (int kept = 0; kept < 2; kept++) {
        uint64_t tables[PAGE_TABLE_ALLOCATION_BATCH_CAPACITY] = {0};
        gProtectFails = !kept;
        gProtectKeepsPages = kept;
        check(take(2, tables) == 0, "a batch is taken although its pages stay mapped");
        check(!gReserved, "the range is not given back after a failure");
        for (size_t index = 0; index < 2; index++) {
            check(gTables[index].parentEntry != 0, "a table is detached after a failure");
            check(gTables[index].refcount == 0, "the references are not restored after a failure");
        }
    }

    return gFailures ? 1 : 0;
}
