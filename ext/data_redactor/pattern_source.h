#ifndef DATA_REDACTOR_PATTERN_SOURCE_H
#define DATA_REDACTOR_PATTERN_SOURCE_H

/* What the source of a custom pattern, a POSIX ERE regcomp accepts, says about
 * where it can match. Plain C, no Ruby API. */

/*
 * The fixed ASCII text every match of the pattern starts with ("EMP-" for
 * `EMP-[0-9]{6}`), not counting the character that a hand-written boundary,
 * `(^|[^...])CORE([^...]|$)`, takes before it. NULL if there is none, or on
 * allocation failure; the caller frees it.
 */
char *dup_prefix(const char *source);

/*
 * What a byte means to the pattern, for deciding whether redacting a match can
 * make it match right next to it: `[^0-9]emp` finds nothing in "7emp", but does
 * in "[REDACTED]emp". That takes a BYTE_BLOCKS on the redacted side of the edge
 * and, on the other, a BYTE_MATCHES: one a token can start or end with. When in
 * doubt both are set, which only costs a second search.
 */
enum { BYTE_BLOCKS = 1, BYTE_MATCHES = 2 };
void classify_bytes(const char *source, int boundary, unsigned char bytes[256]);

#endif
