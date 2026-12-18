#pragma once
#include <stdint.h>
#include <stddef.h>
// Both arguments are non-null NUL-terminated UTF-8. Free each result once.
char *ph_command(const char *operation, const char *data);
void ph_free(char *result);
// Caller provides readable/writable memory of the specified length until return.
void ph_send(const uint8_t *packet, size_t length);
size_t ph_recv(uint8_t *buffer, size_t capacity);
