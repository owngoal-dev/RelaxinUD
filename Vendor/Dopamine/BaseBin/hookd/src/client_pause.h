#ifndef CLIENT_PAUSE_H
#define CLIENT_PAUSE_H

#include <mach/mach.h>

/// Stops all threads of a client before the code at an address is changed, with none of them inside that code.
///
/// While hookd writes, the whole page cannot be executed. And a thread inside the code would go on in the middle of the
/// new instructions. So would a thread that waits in a hooked system call: it returns to the third instruction.
/// opainject freezes such a thread for as long as launchdhook sets its hooks, so it is let out first.
///
/// Returns a token for client_pause_end, or MACH_PORT_NULL if the client cannot be stopped. If hookd dies, the kernel
/// lets the client go on.
task_suspension_token_t client_pause_begin(task_t task, vm_address_t address, vm_size_t size);

void client_pause_end(task_suspension_token_t token);

#define CLIENT_PAUSE_ATTEMPTS 1000
#define CLIENT_PAUSE_RETRY_US 1000

#endif
