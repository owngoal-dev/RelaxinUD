#ifndef STATUS_H
#define STATUS_H

#include <mach/kern_return.h>

/*
 * A status is one int that says what went wrong and what kind of number it is. The kinds
 * overlap: 8 is ENOEXEC, KERN_NO_ACCESS, SIGFPE, or whatever a program means by exit code 8.
 * So an errno stays as it is, and the others are converted where they come from.
 *
 * 0 is success, and -1 a failure that nobody gave a reason for. Never print the number itself
 * or give it to strerror(): only jbstatus_string knows what it means.
 */
int jbstatus_from_mach(kern_return_t code);
int jbstatus_from_wait(int waitStatus); /* what waitpid gives */

/* Such as "Exec format error (errno 8)" or "exit code 8". Valid until the thread's next call. */
const char *jbstatus_string(int status);

/* For an NSError or another API that only takes an errno. EIO if the status is something else. */
int jbstatus_errno(int status);

#endif
