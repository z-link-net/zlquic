#include <stdio.h>
#include <stdarg.h>

void zlquic_ngtcp2_log_printf(void *user_data, const char *format, ...) {
    (void)user_data;
    va_list ap;
    va_start(ap, format);
    fprintf(stderr, "[NGTCP2] ");
    vfprintf(stderr, format, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}
