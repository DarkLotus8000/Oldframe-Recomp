//! Verified U5.1 startup scope and explicit fixture boundaries.
use super::Policy;
use serde_json::json;
use std::collections::{BTreeMap,BTreeSet};

const ENTRY:u64=0xf17d46;
const CHECKPOINT:u64=0xf17bd9;
const STOPS:&[u64]=&[0xf23011, 0xf23016, 0xf17c56, 0xf22eb4, 0xf17c67,
         // The nonzero 01359DB0 callback arm remains a runtime boundary; the
         // verified zero arm returns normally from __cinit.
         // __cinit failure exits through _amsg_exit; the successful startup
         // fixture proceeds directly to __wincmdln.
         0xf207ff, 0xf17ccb, 0xcadf10, 0xf17cf3,
         // The verified job-name lookup misses; its indirect assertion path is
         // retained as an explicit runtime boundary.
         0xc3d37d, 0xc6bd0d, 0xc6bd6e, 0xcb0ae3, 0xcb0b44,
         0xd5decd,
         // The job-name lookups are expected to miss in the startup fixture.
         // Keep their indirect assertion handlers as explicit untaken paths.
         0x512c43, 0x512ca4,
         // EncodeSampleJob lookup is expected to miss; the assertion callback
         // and already-initialized guard return remain explicit variants.
         0x69a83d,
         // Untaken variants in the general string search and u32-vector
         // insertion helpers remain separately testable boundaries.
         0x4b481c, 0x512a60, 0x512c68, 0x512cc9,
         // Capacity variants not taken by the current registration fixture.
         0x512d5c, 0x512d9e, 0x5d2d16,
         0x69a862, 0x69a8cd, 0x69a916,
         // The completed first registration group takes growth for its final
         // descriptor append and spare capacity for the static-table append.
         0x6c5f13, 0x6c5f56,
         // Later registration fixtures take the opposite capacity arms:
         // 004BF010 grows, while 0091FE80 and 00B4C1F0 have spare capacity.
         0x4bf0c6, 0x91feda, 0xb4c2fe,
         // 0095B0A0 grows its descriptor vector and has spare capacity for its
         // static table. 009FF2D0 has spare capacity; its growth remains a
         // fixture-untaken variant. A later group now exercises its guard return.
         0x95b147, 0x95b189, 0x9ff580,
         // 00C3D340 grows the shared job vector in the fixture; its
         // spare-capacity return remains a separate variant.
         0xc3d3a2,
         // 00C6BCD0 grows the first job-vector insert and has spare capacity
         // for the second; retain their opposite arms and guard return.
         0xc6bd32, 0xc6bdbc, 0xc6bdde,
         // 00CB0A70 grows the first job-vector insert and uses spare capacity
         // for the second job, named descriptor, and static-table appends.
         0xcb0b08, 0xcb0b82, 0xcb0bd0, 0xcb0c06,
         // 00D5DE90 has spare job-vector capacity in this fixture; retain its
         // growth arm and initialized guard return as explicit boundaries.
         0xd5df1b, 0xd5df3d,
         // 00DD8C00 grows its named descriptor append and has spare capacity
         // while processing the static descriptor table.
         0xdd8f0f, 0xdd8f56,
         // 00DCF660 repeats fourteen job-vector insertions. Preserve the
         // opposite capacity arm for each observed insert and its guard return.
         0xdcf6c2, 0xdcf73a, 0xdcf799, 0xdcf7f8, 0xdcf83e,
         0xdcf8b6, 0xdcf915, 0xdcf974, 0xdcf9d3, 0xdcfa32,
         0xdcfa78, 0xdcfaf0, 0xdcfb4f, 0xdcfbae, 0xdcfbbf,
         // Guarded no-op return and the next registration-group call.
         // First registry insertion starts empty; spare-capacity behavior is
         // admitted when the next descriptor reaches the same helper.
         
         // Untaken vector-insert variants for the first empty-table growth:
         // existing capacity, 1.5x capacity, old-buffer release, and the
         // allocator's 16-byte-alignment specialization.
         0x57bef0, 0x417f49,
         // The fixture's linked descriptor append starts with a full vector;
         // retain the spare-capacity arm as an explicit later variant.
         0x420af8,
         // STARTUPINFO supplied-show-window variant; the fixture uses SW_SHOWDEFAULT.
         0xf17cdd,
         // WinMain command-line option alternatives not selected by the
         // deterministic command line: the first/second/third option matches,
         // owned temporary-string cleanup, and the alternate factory.
         0x4011ff, 0x401239, 0x40126a, 0x4012b0, 0x4012f7, 0x401314,
         // Byte-string search variants not selected by the current command
         // line: scan continuation, longer match, one-byte/empty needles,
         // successful multi-byte match, and the one-byte optimized helper.
         0xf177a7, 0xf177c7, 0xf177f9, 0xf17800,
         // 00CB8FC0 success-path variants: assertion callback after a failed
         // completion-port creation and three allocation-failure throw paths.
         0xcb8ff4, 0xcb916a, 0xcb917f, 0xcb9194,
         // Entry to the constructed object's first virtual setup wrapper.
         0xcb1c60,
         // 00CB8BC0 assertion branches and the first successful API boundary.
         0xcb8bd0, 0xcb8bfb, 0xcb8c14, 0xcb8c5f, 0xcb8cc5,
         // Continue only after the engine-core child itself has returned.
         0xd473f4,
         // Rich-edit load failure diagnostics remain an explicit variant.
         0xcb8c83,
         // Existing-instance assertion path in the engine-core initializer.
         0xcad481,
         // Engine-path assertion traps remain explicit failure variants.
         0x41b2b7, 0x41b392, 0x41818c, 0x4181d0, 0x4184d2,
         0x4405e9, 0x440619, 0x4403b5,
         // Untaken engine-path assertion, API-failure, capacity, and return
         // variants remain bounded until their own fixtures are admitted.
         0x41817d, 0x4181c1, 0x418279,
         // These continuations require their translated child to return. The
         // current checkpoints intentionally stop inside that child, so do not
         // claim coverage of the caller tails yet.
         0x43fd9b, 0x440394, 0x4403a6, 0x4405da, 0x440605,
         0x440627, 0xcad471,
         // UTF-8 conversion grows once from inline storage in the verified
         // path; later reallocation remains an explicit alternative boundary.
         0x415310,
         // The verified global path owns ordinary capacity; lazy materializing
         // of shared (-1 capacity) strings remains an alternative boundary.
         0x415640,
         // Engine-path helpers have verified growth/copy behavior for the
         // startup fixture. Keep their empty/shared-string, spare-capacity,
         // cleanup, and alternate normalization blocks explicit until focused
         // variants exercise them; do not count decoded-but-untaken blocks.
         0x41540a, 0x4154a7, 0x4154e6, 0x4154f4, 0x41552e, 0x41553c,
         0x415c1f, 0x415cb6, 0x415ceb,
         0x4162ad, 0x416324, 0x416695, 0x41677a,
         0x4182c0, 0x41834d, 0x41836a, 0x418382, 0x4183e4,
         0x4184ac, 0x4184c3, 0x418500,
         0x41b247, 0x41b291, 0x41b2a8, 0x41b2f0,
         0x41b36d, 0x41b383, 0x41b3cb,
         // Locale-dependent slow path of CRT isspace; the initialized startup
         // fixture takes the translated ctype-table fast path.
         0xf199bb,
         // Append helper reached while formatting the first parsed token.
         0x416f10,
         // Engine-path availability check reached by the writability probe.
         0x444750,
         // First-token insertion helper reached before that append path.
         // Its first dependency is the reusable CRT case-insensitive compare.
         // Locale and invalid-parameter alternatives remain explicit; startup
         // reaches the ASCII comparison child.
         0xf1a754, 0xf1916a, 0xf1a94e,
         // Existing mutex / GetLastError failure cleanup and its assertion.
         0xcad4e9,
         // Optional engine predicate callback remains unresolved until the
         // translated global state selects that branch in production.
         0xcad59f, 0xcad5a9, 0xcad83e,
         // TLS setup failure assertion callback.
         0xcad555,
         0x417fd7, 0x41800f, 0x418055, 0x41805d,
         // Resolver fallback and activation failure arms are not taken by the
         // deterministic successful startup fixture.
         0x418033, 0x418da8, 0xcb2873,
         0x418af1, 0x418b51, 0x418c12, 0x418d12,
         0x418b21,
         0x418d6b, 0x418d7e, 0x418ddb,
         // Activation-context cleanup error preservation is admitted as a
         // separate variant; the successful startup path skips these calls.
         0xca610b, 0xca6149, 0xcb28e8, 0xcb2922,
         // Cached DeactivateActCtx avoids these repeated resolver arms.
         0xca6123, 0xcb28fc,
         0x401333,
         // The factory allocation-failure return and continuation after the
         // first virtual setup call are not taken by the current bounded path.
         0xca912f, 0x6c4839,
         // __wincmdln fixture variants: uninitialized ctype,
         // missing process command line, quoted executable name, and DBCS lead.
         0xf22697, 0xf226a6, 0xf226bd, 0xf226d4,
         // Multimedia timer API failure diagnostics use the installed indirect
         // assertion callback; the deterministic fixture exercises success.
         0x41cdad, 0x41cdd0,
         // First-call timing fixture: initialization is already seeded in
         // 01317F10; repeated callback replacement is a later runtime variant.
         0x41d070, 0x4171df,
         0xf17c80, 0xf17ca6, 0xf17cb7, 0xf209a8, 0xf22026, 0xf22a8a,
         0xf22aa2, 0xf22a11, 0xf22506, 0xf22357, 0xf20706, 0xf26291, 0xf262c9,
         0xf262b1, 0xf262f5,
         0xf227f4, 0xf22823, 0xf22872, 0xf22896, 0xf228a2, 0xf228cc,
         0xf22908, 0xf2292b, 0xf229a6,
         0xf227a0, 0xf227b7, 0xf1a8fc,
         0xf226f1, 0xf22704, 0xf22707,
         0xf17a06, 0xf17a24, 0xf17a3d, 0xf17a90, 0xf182d6,
         0xf18265, 0xf182aa,
         0x423b34,
         0x423ad7,
         // Untaken allocation-failure and heap-string cleanup arms in the
         // constructor 2145-2213 batch.
         0x108ecd7, 0x108ecec, 0x108eda7, 0x108edbc,
         0x108ee59, 0x108eef9,
         0x1090057, 0x109006c, 0x1090127, 0x109013c,
         0x10911da,
         0x10676f3,
         0x10683e3,
         0x106847c,
         0x1068949,
         0x10689e9,
         0x1068abc,
         0x1068b8c, 0x1068c5c, 0x1068d2c, 0x1068dfc,
         0x1068f39, 0x1069089, 0x106915c,
         0x106922c,
         0x106937c, 0x106939d, 0x106944c, 0x106946d,
         0x1069629, 0x10696c9,
         0x1069a89,
         0x43edfe, 0x43ee1f, 0x43ee08, 0x43ee43, 0x43ee6c, 0x43eece, 0x43eee9,
         0x422cb1, 0x422d2f,
         0x41d209,
         0x479174, 0x47919f,
         0x4a5244, 0x4a527e,
         0x106bd43,
         0x106cd3b,
         0x106cd9a,
         0x106d8c7, 0x106d8dc, 0x106d8fd,
         0x106d997, 0x106d9ac, 0x106d9cd,
         0x106da67, 0x106da7c, 0x106da9d,
         0x106dd09,
         0x106e059, 0x106e0f9,
         0x106e1cc,
         0x106e1b7,
         0x106e287, 0x106e29c,
         0x106e447, 0x106e45c,
         0x106e517, 0x106e52c,
         0x106e5e7, 0x106e5fc,
         0x106e6b7, 0x106e6cc,
         0x106e787, 0x106e79c,
         0x106e857, 0x106e86c,
         0x106e909, 0x106e92a, 0x106e9a9, 0x106e9ca,
         0x106eaa9, 0x106eb49, 0x106ebe9, 0x106ec89, 0x106edc9,
         0x106ee87, 0x106ef57, 0x106f027, 0x106f0f7,
         0x106f1c7, 0x106f297,
         0x106ee9c, 0x106f03c, 0x106f10c, 0x106f1dc,
         0x106f367, 0x106f437, 0x106f507, 0x106f5d7,
         0x106f6a7, 0x106f777,
         0x106f37c, 0x106f44c, 0x106f5ec, 0x106f6bc, 0x106f78c,
         0x106f9b7, 0x106fa87, 0x106fdb7,
         0x106f9cc, 0x106fa9c, 0x106fc09, 0x106fca9, 0x106fdcc,
         0x106fe87, 0x106ff57, 0x1070027,
         0x106fe9c, 0x106febd, 0x106ff6c, 0x106ff8d,
         0x107003c, 0x107024a,
         0x1070443,
         0x1071917, 0x1071c97,
         0x1071499, 0x1071539, 0x10715d9, 0x1071679,
         0x1071719, 0x10717b9, 0x1071859,
         0x107192c, 0x107194d, 0x1071cac, 0x1071ccd,
         0x1071d67,
         0x1071d7c, 0x1071d9d, 0x1071e19, 0x107237a, 0x10723ca,
         0x1072ad7, 0x1072ba7, 0x1072c77, 0x1073017,
         0x1072aec, 0x1072bbc, 0x1072c8c, 0x1072cad,
         0x1072d29, 0x1072dc9, 0x1072eb9, 0x1072f59,
         0x107302c, 0x107304d,
         0x10731a4,
         0x1073b37, 0x1073b4c,
         0x1073c07, 0x1073d27, 0x1073df7, 0x1073ec7, 0x1073f97,
         0x1073c1c, 0x1073d3c, 0x1073e0c, 0x1073e2d,
         0x1073edc, 0x1073fac,
         0x1074049, 0x10740e9, 0x1074189, 0x1074229,
         0x1074337, 0x1074547, 0x1074617,
         0x107434c, 0x10743e9, 0x107455c, 0x107462c,
         0x10746c9, 0x1074989,
         0x1074d77, 0x1074e47, 0x10751b7, 0x1075287,
         0x1074d8c, 0x1074e5c, 0x1074ef9, 0x1074f99,
         0x10751cc, 0x107529c,
         0x1075357, 0x1075427, 0x10754f7, 0x10755c7,
         0x1075697, 0x1075767, 0x1075837, 0x1075907,
         0x10759d7, 0x1075aa7, 0x1075d57,
         0x107536c, 0x107543c, 0x107545d, 0x107550c,
         0x10755dc, 0x10756ac, 0x107577c, 0x107584c,
         0x107591c, 0x10759ec, 0x1075abc, 0x1075b59,
         0x1075c99, 0x1075d6c, 0x1075e09, 0x1075ea9,
         0x1076967,
         0x10766c9, 0x1076769, 0x1076809, 0x10768a9, 0x107697c,
         0x1076ab9,
         0x1076dd7, 0x1076dec, 0x1076e0d,
         0x1076ea7, 0x1076ebc, 0x1076edd, 0x107707a,
         0x10774da, 0x107752a,
         0x1077bc7, 0x1077bdc, 0x1077bfd,
         0x1077c97, 0x1077cac, 0x1077ccd,
         0x1077d49, 0x1077de9, 0x1077f97, 0x1077fac,
         0x1078067, 0x107807c, 0x1078137, 0x107814c,
         0x1078207, 0x107821c, 0x107823d, 0x10782b9, 0x1078359,
         0x10783f9, 0x1078499, 0x10785d9, 0x1078679,
         0x10787d7, 0x10787ec, 0x10788a7, 0x10788bc,
         0x1078b67, 0x1078b7c,
         0x1078c37, 0x1078c4c, 0x1078ce9,
         0x107afea,
         0x107b03a,
         0x107b5a7, 0x107b5bc, 0x107b5dd,
         0x107b677, 0x107b68c, 0x107b6ad,
         0x107b747, 0x107b75c,
         0x107b817, 0x107b82c,
         0x107b8e7,
         0x107bf2a,
         0x107c187, 0x107c19c,
         0x107c257, 0x107c26c,
         0x9afd92, 0x9afda7, 0x9afdbc,
         0x9afdd1, 0x9afde6, 0x9afdfb,
         0x988798,
         0x98a677, 0x98a695, 0x98a6f7, 0x98a755,
         0x107c32a, 0x107c376, 0x107c3b8, 0x107c3fa,
         0x107c43c, 0x107c47e, 0x107c4c6, 0x107c508,
         0x107c54a, 0x107c58c, 0x107c5ce, 0x107c616, 0x107c658,
         0x107c6aa, 0x107c6f6, 0x107c738, 0x107c7bc, 0x107c7fe,
         0x107c846, 0x107c888, 0x107c8ca, 0x107c90c, 0x107c94e,
         0x107c996, 0x107c9d8, 0x107ca1a, 0x107ca5c, 0x107ca9e,
         0x107cae6, 0x107cb28, 0x107cb6a, 0x107cbac, 0x107cbee,
         0x107cc36, 0x107cc78, 0x107ccba, 0x107ccfc, 0x107cd3e,
         0x107cd86, 0x107cdc8, 0x107ce0a, 0x107ce4c,
         0x107cf5f,
         0x107cfda, 0x107d026, 0x107d068, 0x107d0aa, 0x107d0ec,
         0x107d12e, 0x107d176, 0x107d1b8, 0x107d1fa, 0x107d23c,
         0x107d27e, 0x107d2c6, 0x107d308, 0x107d34a, 0x107d38c,
         0x107d3ce, 0x107d416, 0x107d458, 0x107d49a, 0x107d4dc,
         0x107d51e, 0x107d566, 0x107d5a8, 0x107d5ea, 0x107d62c,
         0x107e139,
         0x107e339, 0x107e35a,
         0x107e3d9,
         0x107e479, 0x107e49a,
         0x107e537, 0x107e54c,
         0x107e607, 0x107e61c,
         0x107e6d7, 0x107e6ec,
         0x107e9e7, 0x107e9fc, 0x107ea1d,
         0x107eab7, 0x107eacc, 0x107eaed,
         0x107f257, 0x107f26c,
         0x107f327, 0x107f33c,
         0x107f3f7, 0x107f40c, 0x107f42d,
         0x107f4a9,
         0x107f689,
         0x107f747, 0x107f75c, 0x107f77d,
         0x107f817, 0x107f82c, 0x107f84d,
         0x107f8e7, 0x107f8fc,
         0x107fa57, 0x107fa6c,
         0x107fb27, 0x107fb3c,
         0x10801f7, 0x108020c,
         0x10802c7, 0x10802dc,
         0x1080397, 0x1080467, 0x1080537, 0x108054c,
         0x10805e9, 0x1080689, 0x10807c9, 0x1080869,
         0x1080ac7, 0x1080adc,
         0x1080b97, 0x1080bac,
         0x1080c49, 0x1080ce9,
         0x1080e99, 0x1080f39, 0x1080fd9, 0x1081079,
         0x10812a9,
         0x1081929,
         0x10819e7, 0x10819fc, 0x1081a1d,
         0x1081ab7, 0x1081acc, 0x1081aed,
         0x1081bd7, 0x1081bec,
         0x1081ca7, 0x1081cbc,
         0x1081d77, 0x1081d8c,
         0x1081e47, 0x1081e5c,
         0x10825b7, 0x10825cc,
         0x1082937, 0x108294c,
         0x10829e9, 0x1082a89, 0x1082b29,
         0x1082e47, 0x1082e5c,
         0x1082f17, 0x1082f2c,
         0x1083109,
         0x1083217, 0x108322c, 0x108324d,
         0x10832e7, 0x10832fc, 0x108331d,
         0x1083399, 0x10833ba,
         0x1083439, 0x108345a,
         0x10834d9, 0x10834fa,
         0x1083579, 0x10836b9, 0x1083759, 0x10837f9,
         0x10838b7, 0x10838cc,
         0x1083987, 0x108399c,
         0x1083a57, 0x1083a6c,
         0x1083b27, 0x1083b3c,
         0x1083ce7, 0x1083cfc,
         0x1083fa7, 0x1083fbc,
         0x10840c9,
         0x1084227, 0x108423c, 0x108425d,
         0x10842f7, 0x108430c, 0x108432d,
         0x10843c7, 0x10843dc,
         0x10844e7, 0x10844fc,
         0x10845b7, 0x10845cc,
         0x1084669,
         0x1084a97, 0x1084aac,
         0x1084b67, 0x1084b7c,
         0x1084e57, 0x1084e6c,
         // Untaken allocation failures and heap-string cleanup, constructors 1601-1650.
         0x10865e7, 0x10865fc, 0x1086787, 0x108679c,
         0x10867bd, 0x1086a69, 0x1086b27, 0x1086b3c,
         0x1086bf7, 0x1086c0c, 0x1086cc7, 0x1086cdc,
         0x1086de7, 0x1086dfc, 0x1086e1d, 0x1086eb7,
         0x1086ecc, 0x1086eed, 0x1086f87, 0x1086f9c,
         0x1087057, 0x108706c, 0x1087127, 0x108713c,
         0x10871f7, 0x108720c, 0x10872c7, 0x1087397,
         0x1087467, 0x108747c, 0x1087537, 0x108754c,
         0x1087607, 0x10876d7, 0x10876ec, 0x1087789,
         0x1087829, 0x1087969, 0x1087a09, 0x1087aa9,
         // Untaken allocation failures and heap-string cleanup, constructors 1651-1886.
         0x1087b49, 0x1087ec7, 0x1087edc, 0x1087f97, 0x1087fac,
         0x1088067, 0x108807c, 0x1088119, 0x10882c7, 0x10882dc,
         0x1088397, 0x10883ac, 0x1088449, 0x1088577, 0x108858c,
         0x10885ad, 0x1088647, 0x108865c, 0x108867d, 0x1088717,
         0x108872c, 0x108874d, 0x10887e7, 0x10887fc, 0x108881d,
         0x10888b7, 0x10888cc, 0x1088987, 0x108899c, 0x1088a57,
         0x1088a6c, 0x1088b27, 0x1088b3c, 0x1088bd9, 0x1088c79,
         0x1088d19, 0x1088db9, 0x1088e59, 0x1088ef9, 0x1088f99,
         0x1089777, 0x108978c, 0x1089847, 0x108985c, 0x108b6da,
         0x108b72a, 0x108b77a,
         // Default ServerStartupArgs destructor: empty vectors, shared defaults,
         // and inline small string make these cleanup branches untaken.
         0x915633, 0x91564d, 0x915667, 0x915683,
         0x91569c, 0x9156b1, 0x9156ca, 0x9156e0, 0x9156e6,
         // Empty source vectors skip allocation and element copying.
         0x81d2a8, 0x422f48,
         // Inline small-string cleanup is untaken in constructors 1893-1986.
         0x108cf9a, 0x108cfea,
         0x108d2ba,
         0x1067529,
         // 00420BC0 paired-vector insertion variants not taken by the first
         // observed growth: capacity available and the alternate 1.5x
         // capacity selection.
         0x420bf0,
         // The paired-record appends in 00420D70 and 00654C00 are full in the
         // verified fixture and take their growth arms.
         0x654c63,
         0xf2d4f3, 0xf1a754, 0xf303a5, 0xf303e3, 0xf21d4b, 0xf22ac4,
         0xf21e59, 0xf21f70];

// Direct callees remain explicit execution boundaries until promoted to this set.
const PRODUCTION_ONLY_ROOTS:&[u64]=&[0xf180b1, 0xf18111, 0xf25852, 0xf256b8, 0xf18c3a, 0xf19300,
                         0x405590, 0x4132a0, 0x4137d0, 0x415310, 0x4153c0, 0x4158d0, 0x415ae0, 0x415b30,
                         0x415e10, 0x415e80, 0x418070, 0x418550, 0x4186f0, 0x419d20, 0x419d60, 0x419da0, 0x41cb20, 0x41d060, 0x41d560, 0x421860, 0x4227f0,
                         0x423280, 0x4241c0,
                         0x423730, 0x443a20, 0x443bd0, 0x460ac0,
                         // Manager registration: translate original code in production, keep its fixture contract.
                         0x43eb90,
                         0xf18390, 0xf196d0, 0xf196fb, 0xf19e1f, 0xf1a754, 0xf1a94e, 0xf1abc0, 0xf1abf0,
                         0xf1ccd7, 0xf1cd65,
                         0xf1cede, 0xf23cff, 0xf2ab5d,
                         // Runtime reaches the original SIMD zero-fill continuation at the end of [f23d32,f23d41).
                         0xf23d41,
                         0xf227c4, 0xf22b2e, 0xf22c70, 0xf22ce9,
                         0xf2521f, 0xf253af, 0xf25453, 0xf254cf, 0xf25ba9, 0xf25d90,
                         0xf26470, 0xf264b0, 0xf26500, 0xf26890, 0xf28c15,
                         0xf307cd, 0xf30820, 0xf31d2e, 0xf31e15];
const AUTO_FUNCTION_ROOTS:&[u64]=&[
        0x6c5a20, 0x5b4520, 0x420ac0, 0x4209a0, 0x420d40, 0x57bec0,
    0x417f40, 0x417f80,
    0x478590, 0x477620, 0x4760a0, 0x4745f0, 0x473dc0, 0x473dd0,
    0x473db0, 0x473550, 0x4240c0, 0x46fd00, 0x46e9f0, 0x4251d0,
    0x45cb10, 0x459170, 0x455680, 0x455660, 0x455620, 0x455610,
    0x455650, 0x455640, 0x455630, 0x455670,
    0x5b44a0, 0x5c8b00, 0x5c6650, 0x5c65a0, 0x5bf1d0, 0x5bea90,
    0x5bccf0, 0x5baea0, 0x5ba250, 0x5b5aa0, 0x5b4550,
    0x4b8360, 0x4bd150, 0x4bcb80, 0x4b86a0,
    0x401560, 0x4051b0, 0x403020, 0x402b00, 0x402150, 0x402070,
    0x654c00, 0x654ba0, 0x668ef0, 0x668ee0, 0x654cd0, 0x654cc0,
    0x6741a0, 0x66ed30, 0x65fb90, 0x420d70,
    0x420bc0, 0x420ca9, 0xc69170, 0x575130,
    0x5ee220, 0x5ee060,
    0x6280b0, 0x627ca0, 0x627aa0, 0x606290, 0x626dd0, 0x626430,
    0x6250b0, 0x624eb0, 0x624a60, 0x624a50, 0x621e30, 0x61fa20,
    0x61ce00, 0x61b140, 0x61ab60, 0x606270, 0x616f20, 0x616ee0,
    0x5f5e50, 0x5f64a0, 0x5f5630, 0x616c70, 0x616c60, 0x5f5620,
    0x616b50, 0x611f70, 0x5ef480, 0x5ef440, 0x5ef450, 0x5ef470,
    0x5ef490, 0x5ef460, 0x610620, 0x60fb70, 0x60fb60, 0x60fb50,
    0x512c00, 0x4b47e0, 0x512a30, 0x5126c0, 0x4bf010, 0x4beeb0,
    0xc3ce8b, 0xc3ce91, 0xc3ce9d, 0xc3cea3, 0xc3ceef,
    0x4014bf, 0x4014c5, 0x4014cb, 0x4014d1, 0x4014d7, 0x4014e3,
    0x401513,
    0xd7f4c0, 0xc3d340, 0xc6bcd0, 0xf132e0,
    0xcb0a70, 0xcb0730, 0xca52d0, 0xca5240, 0xd5de90,
    0xdd8c00, 0xdd8600, 0xdcf660,
    0x4011c7, 0xf17780, 0xca9110, 0xcb8fc0, 0xd489d0, 0xcad1a0,
    0x6c4800, 0x6c4820, 0x41d100, 0x445c60, 0x418a00, 0xcb8bc0,
    0xcb2820, 0x418d60, 0x418b60, 0x417fc0, 0x418ad0, 0x418b30,
    0x418d53, 0x418b00, 0xca6060, 0xca60fa, 0xcb28d2, 0xd473e0,
    0xcad420, 0x41b3f0, 0x41b200, 0x418530, 0x418160, 0xca5230,
    0x43fd90, 0x4405d0, 0x440350, 0x415be0, 0x415400,
    0x443bb0, 0x416680, 0x416770, 0x4154a0, 0x416470, 0x4162a0,
    0x43feb0, 0x421880, 0x4198f0, 0x419940, 0x41c300, 0x41c590, 0x41c690, 0x41c9e0, 0x4264e0, 0x4268c0, 0x444ba0, 0x445ce0, 0x445d50, 0x446110, 0x446180, 0x69b510, 0xcad0a0, 0x41a2b0, 0xf19a0c, 0x415de0,
    0x41a180,
    0xf1922a,
    0xf19131,
    0xf18ad6,
    0x419fa0,
    0xb4c1f0, 0xb4b950, 0x91fe80, 0x91fdb0,
    0x9ff2d0, 0x9febb0, 0x95b0a0, 0x95afc0,
    0x69a800, 0x69a760, 0x6b7e80, 0x69ab60, 0x5d2c90, 0x6c4960, 0x104b220,
    0x6c5a78,
];
const RANGES:&[[u64;2]]=&[[ENTRY, ENTRY + 10], [0x401140, 0x4011c7],
          [0x4014a0, 0x4014bf],
          [0xc3ce70, 0xc3ce8b],
          [0x4189f0, 0x4189f5], [0xca5220, 0xca522a],
          [0x420960, 0x42099c], [0x420ca9, 0x420d40],
          [0xf1835f, 0xf18386],
          [0xf1a8d5, 0xf1a8fc],
          [0x41cd90, 0x41cde4],
          [0x41c790, 0x41c79c], [0x417170, 0x4171ed],
          [0xf19271, 0xf192ab], [0x41d060, 0x41d0f4],
          [0x41d5e0, 0x41d633],
          [0xf23039, 0xf230d4],
          [CHECKPOINT, 0xf17cf3], [0xf20787, 0xf2081e],
          [0xf23cb4, 0xf23cd7], [0xf21d70, 0xf21db5],
          [0xf22ab0, 0xf22ad6], [0xf21dc9, 0xf21e59], [0xf21f5c, 0xf2200e],
          [0xf2301b, 0xf23039], [0xf22ea0, 0xf2301b], [0xf21bbc, 0xf21c06],
          [0xf22bbc, 0xf22c70], [0xf21db5, 0xf21dc9], [0xf25870, 0xf258ff],
          [0xf21d36, 0xf21d69], [0xf21c5d, 0xf21c74],
          [0xf22053, 0xf2209f], [0xf3038d, 0xf3040f],
          [0xf2200e, 0xf22053], [0xf26278, 0xf2630c],
          [0xf22a19, 0xf22ab0],
          [0xf2295e, 0xf22a19], [0xf227c4, 0xf2295e],
          [0xf22689, 0xf227c4],
          [0xf179f2, 0xf17aa3], [0xf182b1, 0xf182e2],
          [0xf181fb, 0xf182b1], [0xf182e2, 0xf18335],
          [0xf192ab, 0xf192d9], [0xf231d7, 0xf231e7],
          [0xf2615a, 0xf2616a], [0xf22323, 0xf22331],
          [0x10670d0, 0x10670e9],
          [0x10670f0, 0x1067112], [0x421ae0, 0x421b00],
          [0x1067120, 0x1067142],
          [0x1067150, 0x1067175], [0x425060, 0x4250dc],
          [0x1067180, 0x10671c7], [0x10671d0, 0x10671f5],
          [0x1067200, 0x106720c], [0x1067210, 0x1067257],
          [0x1067260, 0x106726a], [0x402b40, 0x402b79],
          [0x1067270, 0x10672b7], [0x10672c0, 0x10672cc],
          [0x10672d0, 0x10672dc],
          [0x10672e0, 0x10912d9], [0x4172e0, 0x41739c],
          [0x102ce00, 0x102ce13],
          [0x43a170, 0x43a20b],
          [0x43f080, 0x43f164],
          [0x9155a0, 0x915615], [0xcaf340, 0xcaf3af],
          [0x914420, 0x9144e1], [0x915620, 0x9156f7],
          [0x81d280, 0x81d2f0], [0x422f20, 0x422f90],
          [0x9afc10, 0x9afe10],
          [0x988790, 0x98886d],
          [0x98a660, 0x98a75a],
          [0x1012050, 0x1012080],
          [0x445c60, 0x445c6f], [0x451550, 0x4515ec],
          [0x451d20, 0x451d70], [0x415f00, 0x415f73],
          [0x45b450, 0x45b4d1],
          [0x479120, 0x4791cc],
          [0x4bf4e0, 0x4bf5ca],
          [0xc60fe0, 0xc610ca],
          [0x4a1a30, 0x4a1a59],
          [0x441b90, 0x441be1], [0x49de20, 0x49de29],
          [0x43ed70, 0x43ef2c], [0x43d3d0, 0x43d413],
          [0x422c70, 0x422cec], [0x422cf0, 0x422d61],
          [0x48bc20, 0x48bc5c], [0x48bbe0, 0x48bc14],
          [0x423b10, 0x423b6a],
          [0x423ac0, 0x423b0d],
          [0x419df0, 0x419f96],
          [0x41d1f0, 0x41d209], [0x41d2ef, 0x41d305],
          [0x446700, 0x446739],
          [0x424b60, 0x424be1], [0x423b70, 0x423bcd],
          [0x4a5160, 0x4a52e6],
          [0x558e30, 0x558e5e],
          [0xf22b05, 0xf22b0e],
          [0xf2071e, 0xf20787], [0xf22afc, 0xf22b05],
          [0xf2d4e4, 0xf2d4f3], [0xf1a79d, 0xf1a7ac],
          [0xf23d32, 0xf23d41], [0xf2e4af, 0xf2e4be],
          [0xf2abcf, 0xf2abed], [0xf2e49e, 0xf2e4af],
          [0xcad575, 0xcad59f], [0xcad5a9, 0xcad83e]];

const TRANSLATED_UNVERIFIED:&[u64]=&[
    // Empty-input and multibyte alternatives in the translated UTF-8 helper.
    // Current startup fixtures execute its ASCII path only.
    0x43fec3, 0x43fec5, 0x43fec7, 0x43fecb, 0x43fecd, 0x43fed0,
    0x43fed2, 0x43fed5, 0x43ff1b, 0x43ff1d, 0x43ff20, 0x43ff23,
    0x43ff25, 0x43ff28, 0x43ff29, 0x43ff2a, 0x43ff2c,
    // Caller continuation is generated, but the latest checkpoint stops at the
    // command-setup child entry before that child can return.
    0xcad575, 0xcad578, 0xcad57d,
];

// Whole parser functions were admitted before all alternative branches had fixtures.
const TRANSLATED_UNVERIFIED_RANGES:&[[u64;2]]=&[
    [0x419fa0, 0x41b04b],
    [0xf18ac0, 0xf19a3a],
];
const VERIFIED_RETURNING_CALL_SITES:&[u64]=&[
    // These parser call sites have verified returns even though uncommon
    // logging/allocation branches in their shared callee remain unresolved.
    0x41a6a0, 0x41a6c4, 0x41a6e8, 0x41a708, 0x41a728,
    0x41a7fe, 0x41a881, 0x41a8a8, 0x41a8cf, 0x41aa26,
    0x41aa4d, 0x41aad0, 0x41aaf7, 0x41ab1e, 0x41abcf,
    // The initialized-state path probe at 00419FA0 returns here.
    0x41ae5a,
];
const AUTO_FUNCTION_ENDS:&[(u64,u64)]=&[(0x43eb90,0x43ed65), (0x6c5a78,0x6c5f03), (0xc3ce8b,0xc3ce91),
                      (0xc3ce91,0xc3ce9d), (0xc3ce9d,0xc3cea3),
                      (0xc3cea3,0xc3ceef), (0x4014bf,0x4014c5),
                      (0x4014c5,0x4014cb), (0x4014cb,0x4014d1),
                      (0x4014d1,0x4014d7), (0x4014d7,0x4014e3),
                      (0x4014e3,0x401513), (0x401513,0x401557),
                      (0x4011c7,0x401333), (0xca9110,0xca9132),
                      (0xcb8fc0,0xcb916a), (0xcb8bc0,0xcb8cc5),
                      (0xcb2820,0xcb292a), (0x418d60,0x418ddb),
                      (0x418b60,0x418d53), (0x417fc0,0x41805b),
                      (0x418ad0,0x418afb), (0x418b30,0x418b5b),
                      (0x418d53,0x418d5f), (0x418b00,0x418b2b),
                      (0xca6060,0xca6151), (0xca60fa,0xca6151),
                      (0xcb28d2,0xcb292a), (0xd473e0,0xd4744f),
                      (0xcad420,0xcadf03), (0x41b3f0,0x41b404),
                      (0x41b200,0x41b3f0), (0x418530,0x418544),
                      (0x418160,0x41852a), (0xca5230,0xca5236),
                      (0x43fd90,0x43fddc), (0x4405d0,0x44063b),
                      (0x440350,0x4403ba), (0x415be0,0x415d33),
                      (0x415400,0x415452), (0x443bb0,0x443bbe),
                      (0x416680,0x4166f9), (0x416770,0x4167d4),
                      (0x4154a0,0x41557c), (0x416470,0x4164ba),
                      (0x4162a0,0x416373), (0x43feb0,0x43ff5f),
                      (0x421880,0x4218ac), (0x4198f0,0x4198f4), (0x419940,0x419944), (0x41c300,0x41c37c),
                      (0x41c590,0x41c68a), (0x41c690,0x41c78d), (0x41c9e0,0x41ca3b),
                      (0x4264e0,0x4265f2), (0x4268c0,0x426900), (0x444ba0,0x444c24),
                      (0x445ce0,0x445d49), (0x445d50,0x445eb4), (0x446110,0x446179),
                      (0x446180,0x44627f),
                      (0x69b510,0x69b513), (0xcad0a0,0xcad19c),
                      (0x41a2b0,0x41b04b), (0xf19a0c,0xf19a3a),
                      (0x415de0,0x415dfc), (0x41a180,0x41a2b0),
                      (0xf1922a,0xf19271), (0xf19131,0xf1916a),
                      (0xf18ad6,0xf18b8e), (0x419fa0,0x41a155),
                      (0x104b220,0x104b2d3)];
const AUTO_FACTORY_BATCH_ROOTS:&[u64]=&[0x5126c0, 0x69a760, 0x5d2cb0, 0x6c4960,
                            0x6c5a78, 0x4beeb0, 0xb4b950, 0x91fdb0,
                            0x95afc0, 0x95b0f8, 0x9febb0, 0x9ff340,
                            0xc3ced3, 0xd7f4f2, 0xc3d3b9, 0xc6bdaa,
                            0xf13307, 0xca5240, 0xcb0730, 0xcb0b99,
                            0xd5df09, 0xdd8600, 0xdd8c7c];
const AUTO_FACTORY_BATCH_ENDS:&[(u64,u64)]=&[
    (0x5d2cb0,0x5d2cec), (0x6c5a78,0x6c5f03),
    (0x95b0f8,0x95b131), (0x9ff340,0x9ff559),
    (0xc3ced3,0xc3ceeb), (0xd7f4f2,0xd7f52e),
    (0xc3d3b9,0xc3d3c5), (0xc6bdaa,0xc6bdb6),
    (0xf13307,0xf13313), (0xcb0b99,0xcb0baa),
    (0xd5df09,0xd5df15), (0xdd8c7c,0xdd8ef9),
];
const AUTO_ASSERTION_FUNCTIONS:&[u64]=&[0xdcf660,];

const FACTORY_REGISTRARS:&[(u64,u64)]=&[(0x6c5a78,0x420d70),(0x95b0f8,0x420d70),(0x9ff340,0x420d70),(0xcb0b99,0x420d70),(0xdd8c7c,0x420d70)];
const INDIRECT_IMPORTS:&[(u64,u64)]=&[
    (0xf22eca,0x10a70a8),
    (0xf22ed7,0x10a70a8),
    (0xf22ee4,0x10a70a8),
    (0xf22ef1,0x10a70a8),
    (0xf22f5c,0x10a72f0),
    (0xf22f77,0x10a7284),
    (0xf22f84,0x10a7284),
    (0xf22f91,0x10a7284),
    (0xf22f9e,0x10a7284),
    (0xf22fbf,0x10a7288),
    (0xf22fee,0x10a7288),
    (0x418a25,0x10a70d0),
    (0xcb8fe4,0x10a711c),
    (0xcb8beb,0x10a71a0),
    (0xcb8c26,0x10a75f8),
    (0x417fcd,0x10a70b0),
    (0x418025,0x10a70b0),
    (0x418041,0x10a70a4),
    (0x41804c,0x10a70a8),
    (0x418bfd,0x50050),
    (0x418acc,0x500b0), // CreateActCtxW tail call; original name checked before production emission
    (0x418c39,0x500a0), // original GetModuleHandleExW fallback; validated before production emission
    (0x418af9,0x50060),
    (0x418b59,0x50070),
    (0x418b29,0x50080),
    (0x418dcb,0x50060),
    (0xcb28a8,0x50090),
    (0xca6143,0x50080),
    (0xcb291c,0x50080),
    (0x4181b7,0x10a70bc),
    (0x418205,0x10a70b8),
    (0x41825b,0x10a70b4),
    (0xcad4cf,0x10a7248),
    (0xcad4dc,0x10a70dc),
    (0xcad4f1,0x10a70d4),
    (0x41a065,0x10a7104),
    (0x41a06c,0x10a7118),
    (0x41a0e8,0x10a7114),
    (0x41a0fd,0x10a70d4),
    (0xf22a61,0x10a72c4),
    (0xf22a84,0x10a72c4),
    (0xf18210,0x10a7288),
    (0xf1821d,0x10a7288),
    (0xf18296,0x10a7284),
    (0xf1829e,0x10a7284),
    (0xf25882,0x10a72f8),
    (0xf2588f,0x10a72f8),
    (0xf2589c,0x10a72f8),
    (0xf258a9,0x10a72f8),
    (0xf258b6,0x10a72f8),
    (0xf258d2,0x10a72f8),
    (0xf258e2,0x10a72f8),
    (0xf258f8,0x10a72f8),
];
// Closed verified sets can mix guest functions and host import tokens.
const INDIRECT_TARGETS:&[(u64,&[u64])]=&[
    (0x43ebae,&[0x421860]), (0x43ed50,&[0x421860]),
    (0xf22fc1,&[0x50000,0xf22b05]),
    (0xf22c87,&[0x50010]),
    (0xf22cb6,&[0x50020]),
    (0xf22ff0,&[0x50020,0x10a72f0]),
    (0xf207a7,&[0xf18111]),
    (0xf2077a,&[0xf179f2,0xf182b1,0xf192ab,0xf231d7,0xf25852,0xf2615a,0xf22323]),
    (0x4a5274,&[0x421860]),
    (0x6c4837,&[0xcb8bc0]),
    (0x41a10c,&[0x421860]),
    (0x6c4847,&[0xcb1c60]),
    (0x41b2ad,&[0x421860]),
    (0x41b388,&[0x421860]),
    (0x418182,&[0x421860]),
    (0x4181c6,&[0x421860]),
    (0x4184c8,&[0x421860]),
    (0x4405df,&[0x421860]),
    (0x44060f,&[0x421860]),
    (0x4403ab,&[0x421860]),
    // The sort helper receives its comparator from direct callers. These are
    // all six function entries pushed at those indexed call sites.
    (0x44a6bf,&[0x428e20,0x43b790,0x43b810,0x448730,0x55a330,0x5aa9b0]),
    (0x44a6f6,&[0x428e20,0x43b790,0x43b810,0x448730,0x55a330,0x5aa9b0]),
    (0x44a70f,&[0x428e20,0x43b790,0x43b810,0x448730,0x55a330,0x5aa9b0]),
];

pub(super) fn builtin()->Policy{
    let contracts:Vec<(u64,String,usize,bool)>=serde_json::from_str(include_str!("../../fixture_imports.json")).expect("invalid import contracts");
    let ends:BTreeMap<_,_>=AUTO_FACTORY_BATCH_ENDS.iter().copied().collect();
    let registrars:BTreeMap<_,_>=FACTORY_REGISTRARS.iter().copied().collect();
    let factory_batches=AUTO_FACTORY_BATCH_ROOTS.iter().map(|root|
        json!({"root":root,"end":ends.get(root),"registrars":[registrars.get(root).copied().unwrap_or(0x420d40)]})).collect::<Vec<_>>();
    Policy{
        executable_sha256:"614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae".into(),
        entry:ENTRY,budget:1048576,limit:65536,byte_limit:0x4000,
        ranges:RANGES.to_vec(),stops:STOPS.iter().copied().collect(),
        production_roots:PRODUCTION_ONLY_ROOTS.to_vec(),
        // Resume observed command-line, string-search, activation-context and string-growth branches in production only.
        production_resume_stops:BTreeSet::from([0xf226bd,0xf226d4,0xf177a7,0xf177c7,0xf177f9,0xf17800,0x418c12,0x418d12,0x415cb6,0xcad5a9]),
        // The runtime reaches this branch through a caller also emitted for fixtures.
        production_observed_entries:BTreeSet::from([0x415cb6,0x415e10,0x4186f0,0x4198f0,0x419d20,0x419d60,0x419da0,0x41a831,0x41ae72,0x41c300,0x41c590,0x41c690,0x41c9e0,0x41cb20,0x4264e0,0x4268c0,0x443bd0,0x444ba0,0x445ce0,0x445d50,0x446110,0x446180,0xcad0d1,0xcad575,0xf196fb,0xf19e1f,0x104b220]),
        automatic_roots:PRODUCTION_ONLY_ROOTS.iter().chain(AUTO_FUNCTION_ROOTS).copied().collect(),
        automatic_ends:AUTO_FUNCTION_ENDS.iter().copied().collect(),
        returning_call_sites:VERIFIED_RETURNING_CALL_SITES.iter().copied().collect(),
        returning_targets:BTreeSet::from([0x4198f0,0x419940,0x419d20,0x419d60,0x419da0,0x41c300,0x41c590,0x41c690,0x41c9e0,0x41cb20,0x4264e0,0x4268c0,0x444ba0,0x445ce0,0x445d50,0x446110,0x446180,0x69b510,0xf18390,0xf19711,0x104b220]),
        special_boundaries:BTreeSet::from([0xf187a1,0xf19e60,0xf18186]),
        constructor_table:[0x10a761c,0x10a99ec],assertion_roots:AUTO_ASSERTION_FUNCTIONS.to_vec(),
        factory_batches:json!(factory_batches),
        imports:contracts.iter().map(|(address,_,argc,_)|(*address,*argc)).collect(),
        fixture_imports:BTreeMap::from([(0xf25852,0)]),
        cdecl:contracts.iter().filter(|row|row.3).map(|row|row.0).collect(),
        // __security_check_cookie is void and its verified four-instruction
        // success path does not modify EAX.
        preserve_eax:BTreeSet::from([0xf17ba1]),
        compare_ecx_memory:BTreeMap::from([(0xf17ba1,0x1310b30)]),
        indirect_targets:INDIRECT_TARGETS.iter().map(|(pc,targets)|(*pc,targets.to_vec())).collect(),
        indirect_imports:INDIRECT_IMPORTS.iter().copied().collect(),
        indirect_expected:BTreeMap::from([(0x418041,0x417fb0)]),
        // The resolver distinguishes the two caller-supplied loader thunks.
        indirect_variants:BTreeMap::from([(0x418041,vec![(0x417fb0,0x10a70a4),(0x447250,0x10a70d8)])]),
        u64_div:BTreeSet::from([0xf19e60]),x87_i64:BTreeSet::from([0xf18186]),
        translated_unverified:TRANSLATED_UNVERIFIED.iter().copied().collect(),
        translated_unverified_ranges:TRANSLATED_UNVERIFIED_RANGES.to_vec(),
    }
}
