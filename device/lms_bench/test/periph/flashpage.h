#include <stddef.h>
#include "../fake_flash.h"
void *flashpage_addr(unsigned page);
void flashpage_erase(unsigned page);
void flashpage_write(void *dst, const void *src, size_t len);
