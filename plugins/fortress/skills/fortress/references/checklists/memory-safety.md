# Memory safety (C, C++, unsafe Rust, WebAssembly)

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-121, CWE-122, CWE-125, CWE-190, CWE-416, CWE-415, CWE-476, CWE-908, CWE-134, CWE-843.

## Bounds and sizes

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-121, CWE-122, CWE-125, CWE-129, CWE-131, CWE-190, CWE-191, CWE-193, CWE-805.

**Look for** copies into fixed buffers with a length taken from input or from the source (`strcpy`, `strcat`,
`sprintf`, `gets`, `memcpy`/`memmove` with a length the caller controls, `scanf("%s")`); array indexes and pointer
arithmetic from parsed data checked only against an upper bound, or not at all (a signed index can be negative);
off-by-one sizes (no room for the terminating NUL, `<=` loop bounds, `strncpy` leaving the buffer unterminated);
size arithmetic that can wrap before an allocation (`malloc(count * size)`, `len + 1`, header length minus a fixed
offset) followed by a copy of the unwrapped length; a signed length converted to `size_t` or narrowed to `int` between
the check and the use; length fields in network or file formats trusted without comparison to the bytes actually
received; `alloca` or variable-length arrays sized from input.

**Confirm** by naming the buffer and its size, the length or index source, and the path on which the check is missing
or happens before the arithmetic that breaks it.

**False positives:** `snprintf`/`strlcpy` with the destination's real size; checked multiplication
(`__builtin_mul_overflow`, `reallocarray`, `calloc`); `std::vector::at`, spans or containers with checked access; sizes
from compile-time constants; lengths already clamped to the buffer size on every path.

## Lifetimes, initialization and null

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-416, CWE-415, CWE-825, CWE-762, CWE-476, CWE-252, CWE-908, CWE-457.

**Look for** pointers, references or iterators used after the object is freed, moved or reallocated (a cached
pointer into a vector or string that grows, a callback holding a pointer to a freed request, an error path that frees
and then falls through to code that uses or frees it again); ownership split between two owners without reference
counting; memory freed with the wrong deallocator (`free` on `new`, C `free` on memory allocated by another language
or allocator); returning the address of a stack variable; allocation, `read` or lookup results used without a null
or error check; structs or buffers sent to a client, written to disk or used in a decision before every field is set
(uninitialized padding or stale heap contents can leak secrets and addresses).

**Confirm** by naming the allocation, the free or invalidating operation, and the later use, with the path that
connects them; for leaks, show that uninitialized bytes reach an output.

**False positives:** smart pointers or RAII that own the object for the whole use; pointers set to `NULL` after free
and checked before use; zero-initializing allocation (`calloc`, `= {0}`, explicit `memset`) before the struct leaves
the process; null checks enforced by a non-null type or an earlier abort.

## Format strings

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-134.

**Look for** user or external text passed as the format argument of `printf`-family functions, `syslog`, logging
macros, or the project's own variadic wrappers (`log(msg)` instead of `log("%s", msg)`); wrappers missing the
compiler's format-checking attribute; in higher-level languages, a user-supplied template passed to a formatting call
that can read attributes or fields of the arguments (`user_format.format(obj)` in Python).

**Confirm** by tracing the text from its source to the format position.

**False positives:** constant format strings with user data only in the arguments; formats chosen from a fixed table.

## Unsafe Rust, FFI and type punning

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-843, CWE-416, CWE-125, CWE-908, CWE-762, CWE-190.

**Look for** `unsafe` blocks whose soundness depends on a condition the surrounding safe code doesn't enforce:
`get_unchecked`, `from_raw_parts` or `set_len` with a length from input, `assume_init` or uninitialized buffers handed
to readers, `transmute` between types with different layout or validity rules, lifetimes extended through raw
pointers, `unsafe impl Send`/`Sync` on types with unsynchronized interior state; public safe functions that wrap such
blocks without checking their preconditions; integer arithmetic that wraps silently in release builds (Rust checks
overflow only when overflow checks are enabled for the profile) feeding an index or allocation; FFI boundaries where
strings lack NUL termination, length and ownership disagree between the two sides, a panic or exception crosses the
boundary, or callbacks keep pointers after the call returns. In C and C++: unions or `void *` read as a different type
than was written, `reinterpret_cast` or C casts between unrelated struct types chosen by a tag from input, and integers
converted to pointers.

**Confirm** by naming the invariant the unsafe code assumes and the safe caller or input that breaks it.

**False positives:** unsafe blocks with a `SAFETY` comment whose invariant is actually checked on every path (verify
it); checked casts between plain-old-data types (a derive or helper that verifies layout); tagged unions checked
against the tag before each read; FFI code generated from headers with lengths passed explicitly.

## WebAssembly and native hardening

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-125, CWE-122, CWE-1284.

**Look for** host functions that take a pointer and length from a module and read or write host memory, or linear
memory, without checking the range against the module's memory size; host code that keeps a typed view of linear
memory across a call that may grow it; memory-unsafe source compiled to WebAssembly on the assumption that the
sandbox makes its bugs harmless (an overflow still corrupts neighbouring data in linear memory, and linear memory has
no guard pages between objects); untrusted modules given imports with file, network or process access. In native
build files: hardening flags turned off (`-fno-stack-protector`, `-z execstack`, `-no-pie`, `-z norelro`,
`_FORTIFY_SOURCE` undefined, CFI disabled) for code that parses untrusted input, and debug or address-printing output
(`%p`, raw pointers in errors) that hands an attacker layout information.

**Confirm** by naming the host import and the unchecked range, or the build target, the flag and the
input-handling code it compiles.

**False positives:** host bindings generated by a tool that validates ranges (check what it generates); modules built
from memory-safe source with no unsafe code; disabled hardening flags in test or fuzz targets only. Missing hardening
flags are a defence-in-depth finding, not a vulnerability on their own: report them with the bug they would blunt.
