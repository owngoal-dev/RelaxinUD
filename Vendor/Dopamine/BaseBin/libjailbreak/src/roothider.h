#ifndef ROOTHIDER_H
#define ROOTHIDER_H

#include "roothider/common.h"
#include "roothider/crashreporter.h"
#include "roothider/exec_patch.h"
#include "roothider/jailbreakd.h"
#include "roothider/mach_exc.h"
#include "roothider/ptrace.h"
#include "roothider/xpc_private.h"

extern int roothide_unsupported_request(void);
extern bool roothide_domain_allowed(audit_token_t clientToken);

#endif // ROOTHIDER_H
