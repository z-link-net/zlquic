#include <stdio.h>
#include <stdarg.h>

void zlquic_ngtcp2_log_printf(void *user_data, const char *format, ...) {
    (void)user_data;
    (void)format;
}
