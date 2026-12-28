/* Preincluded when building the client's copy of src/json.c. Keep generic
 * server helper symbols out of applications that link the static library. */
#define release relay_json_release
#define append relay_json_append
#define put relay_json_put
#define printbuf relay_json_printbuf
#define quote relay_json_quote
#define decimal relay_json_decimal
#define base64 relay_json_base64
#define utf8 relay_json_utf8
#define parse_json relay_json_parse
#define free_json relay_json_free
#define field relay_json_field
#define string relay_json_string
