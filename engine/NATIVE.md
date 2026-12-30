# Native code in the Cargo release

Run `sh engine/check_build.sh` from the repository root. It packages the
current sources, extracts them into an empty directory without the old
application, builds and tests there, and checks the manifest. On Linux it
also runs `python3 -B engine/check_native.py` and checks the exported
symbols of the embedding library. The audit can be repeated in the extracted
source directory after the bare build.

## What is measured

The union of Cargo's dependency files for the four executables and embedding
library identifies the local inputs. Paths are resolved before checking for
references outside `engine/`, `rust/` and `etc/`. The only metadata exemptions are the validated archive revision stamp
and Git's HEAD, current branch and packed refs in a development build.
The former C engine lives on main. The Rust line count includes conditional code, comments,
blank lines, tests in the selected source files and shared parser code.
The C count includes headers and the XDP test file declared by the build
script. The percentage describes local source inputs. It excludes third-party
dependencies, generated code, examples, packaging scripts and the installed
public C header. It does not measure object sizes or execution time.

The checker flags new local native inputs and occurrences of the word
`unsafe` in Rust files outside the reviewed set, including comments.
It records the Cargo dependency tree's `-sys` and `-src` packages and ELF
loader dependencies separately. It rejects dependencies on the C engine or
libhtp, path-qualified dependencies and embedded loader search paths.
These checks complement manual review. The names alone cannot identify
native code in every third-party crate or a library opened at runtime.

## Ownership and calls

The executable and engine library forbid unsafe code. The Cargo workspace
uses the HTP `native-only` feature. Production HTP forbids unsafe code too.
Decompressors own the codecs and bounded buffers. They borrow the output
function for one write or finish call. Data hooks look up the transaction
by index through the mutable parser. C transaction hooks, C data pointers
and raw input construction in HTP are compiled for compatibility tests and
the separate legacy API. The derive crate also contains tokens for the C
version of the event trait. Native event derives use the Rust trait.

| Boundary | Contract |
| --- | --- |
| `engine/packet/lib.rs` | Linux priority and packet socket settings use the calling thread and borrowed descriptors. Rust owns packet scheduling, lifetime and shutdown. |
| `engine/packet/device.rs` | Owned Linux datagram sockets query the MTU, hardware type and interface index. SIOCETHTOOL accepts a closed list of value commands with stack storage for each call. Settings changes check the interface index and preserve flags unrelated to LRO. |
| `engine/packet/ring.rs` | A Linux AF_PACKET reader owns a nonblocking descriptor and its RX mapping. A dead libpcap handle with the selected snap length transfers to the Rust pcap binding for filter compilation. The socket copies the compiled expression before binding. One worker acquires the V2 frame or V3 block status, checks record boundaries, and borrows the payload until the next pull releases it. VLAN restoration copies into reader storage. Statistics reads reset the kernel sample. Tap and IPS publish a duplicate descriptor for their peer after opening the ring. An outage withdraws this duplicate under the send lock before leaving the fanout group. Dropping the reader unmaps the ring and closes its descriptor. On shutdown the paired descriptor lives through outstanding verdicts. The last close removes membership. No packet callbacks. |
| `engine/packet/filter.rs` | Load libbpf.so.1 on demand. Keep the library and object alive through program selection, loading and attachment. Release them through the owning handle. The optional AF_PACKET XDP link shares a descriptor among readers on one interface. Install only on a free interface and compare that descriptor atomically at detach. Hardware offload is unverified. Program errors stop startup. Populate requested CPU queues and the index array before publishing their count. Check the map type and use libbpf size checks on each key and value. Pinned maps and kernel flow bypass are unsupported. |
| `engine/packet/trace.rs` and `trace.c` | On Linux with local libunwind, a Rust guard installs and restores two process signal dispositions for standalone runs. The kernel calls the native handler directly. It walks the interrupted thread with a local cursor, writes a bounded trace to standard error, then re-raises the signal with default disposition. The handler never calls back into the application or its loggers. |
| `engine/packet/xdp.rs` and `xdp.c` | With libxdp development files, the shim wraps header-only ring operations and UMEM management. A queue can move to a worker but has a single owner. Receive copies a frame into the Rust buffer before recycling its ring entry. Drop closes the socket and releases memory. Without libxdp the adapter reports that capture is unavailable. `xdp-test.c` exercises memory-backed rings and is linked only for tests. |
| `engine/pcre/lib.rs` | PCRE2 code and context are immutable after construction and shared by reference count. Match data is private to each search. All three allocations have release functions. |
| `engine/magic/lib.rs` | Keep libmagic and its cookie together. Resolve the symbols before opening a cookie. Copy lookup results and load diagnostics while the cookie is valid. A failed load closes the new cookie. Drop worker caches at activation and close each cookie before unloading. |
| `engine/lz4/lib.rs` | Resolve the LZ4 frame API on demand. Rust owns the compression context and sink. The context may move between workers under a mutex. It retains no borrowed data and all calls require exclusive access. Finish the frame and release the context on close. |
| `engine/plugin/{lib,keyword,protocol}.rs` | Loaded libraries outlive the corresponding function pointers. Registration, buffer bounds, worker use and close rules depend on the interface. Plugin code executes in process and must be trusted. |
| `engine/embed/{lib,hashing}.rs` | Applications own input buffers for the duration of synchronous calls. They close opaque workers and hash contexts once. The optional rate callback belongs to the host. |
| `rust/src/ffi/strings.rs`, `rust/src/utils/{duration,ipaddr}.rs` | Embedding helpers translate caller-provided C buffers and return status or length. These entry points require valid storage as documented in their safety contracts. |

See [C integrations](INTEGRATIONS.md) and [the public header](suricata-rust.h)
for callback lifetimes, errors, build commands and examples. No legacy
Suricata shared library is required. Existing C clients and plugins need
the documented source migration and rebuild.

## Dependencies outside the repository

The selected Linux build uses libpcap for capture and BPF compilation,
PCRE2 for rule expressions, zlib for compression and optionally libxdp and libunwind.
The Cargo tree includes libz-sys, pcre2-sys and zstd-sys. The mlua binding
uses vendored Lua 5.4. Its build dependencies include both lua-src and
luajit-src. The latter appearing in the tree does not select LuaJIT.
System libraries or bundled implementations may be selected by the binding
crates according to the build environment. Check the recorded ELF output
for each distribution. In addition to the link-time dependencies, install
libmagic.so.1 and its database for file identification, liblz4.so.1 for
LZ4 output, and libbpf.so.1 for the optional Linux filter loader when
using those features. Keep the usual platform runtime libraries installed.
