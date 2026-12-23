#ifndef DATA_REDACTOR_PATTERN_SOURCE_H
#define DATA_REDACTOR_PATTERN_SOURCE_H

/* What the source of a custom pattern, a POSIX ERE regcomp accepts, says about
 * where it can match. Plain C, no Ruby API. */

/*
 * The part of a boundary-checking pattern that matches the token itself: the
 * whole source with `boundary`, or CORE in a hand-written
 * `(^|[^...])CORE([^...]|$)` such as name_pattern's. The pattern can only match
 * where this does. NULL if there is none, or on allocation failure; the caller
 * frees it.
 */
char *dup_core(const char *source, int boundary);

/*
 * What a byte means to the pattern, for deciding whether redacting a match can
 * make it match right next to it: `[^0-9]emp` finds nothing in "7emp", but does
 * in "[REDACTED]emp". That takes a BYTE_BLOCKS on the redacted side of the edge
 * and a BYTE_MATCHES on the other. When in doubt both are set, which only costs a
 * second search.
 */
enum { BYTE_BLOCKS = 1, BYTE_MATCHES = 2 };
void classify_bytes(const char *source, int boundary, unsigned char bytes[256]);

#endif
