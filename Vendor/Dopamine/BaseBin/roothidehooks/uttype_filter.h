#import <Foundation/Foundation.h>

BOOL rh_uttype_filter_install(void);
void rh_uttype_filter_perform(BOOL hide, void (^operation)(void));
NSString *rh_uttype_safe_fallback_identifier(NSString *identifier);
