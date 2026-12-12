#include <stdio.h>
#include <stdarg.h>

/* Zig 侧导出：收到一整行已格式化的 ngtcp2 日志。 */
extern void zlquic_ngtcp2_log_sink(const char *line);

/*
 * ngtcp2_settings.log_printf 的类型是变参函数指针
 *   void (*)(void *user_data, const char *format, ...)
 * Zig 无法安全地接续 C 变参，故在 C 侧用 vsnprintf 展开后转交 Zig。
 * 仅在 ZLQUIC_NGTCP2_LOG 置位时被挂上（见 engine.zig applyConfig）。
 */
void zlquic_ngtcp2_log_printf(void *user_data, const char *format, ...) {
    char buf[512];
    va_list ap;

    (void)user_data;
    va_start(ap, format);
    vsnprintf(buf, sizeof(buf), format, ap);
    va_end(ap);

    zlquic_ngtcp2_log_sink(buf);
}
