#ifndef HOOKD_TRANSPORT_H
#define HOOKD_TRANSPORT_H

#include <libjailbreak/hookd.h>

int systemhook_hookd_transport_init(void);
int systemhook_hookd_send_msg(struct hookd_mach_msg *message, struct hookd_mach_msg_reply *reply);

#endif
