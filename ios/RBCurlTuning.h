#ifndef RASPBERRY_IOS_CURL_TUNING_H
#define RASPBERRY_IOS_CURL_TUNING_H

#include <stdint.h>

typedef struct {
    uintptr_t base;
    uint64_t text_rva;
    uint64_t text_size;
    uint64_t data_rva;
    uint64_t data_size;
} rb_ios_curl_tuning_image;

/*
 * Install non-fatal libcurl static-CDN URL rewriting and Expect: 100-continue
 * suppression hooks into __DATA,__const vtable slots of the UUID-locked
 * LINEPlay_Store image.
 *
 * cdn_host may be NULL or empty to disable static-CDN URL rewriting while
 * keeping Expect: 100-continue suppression active. Returns 0 on success, -1 if
 * any guard fails (leaving stock behavior untouched).
 */
int rb_ios_curl_tuning_install(const rb_ios_curl_tuning_image *img, const char *cdn_host);

#endif
