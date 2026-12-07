"""Bounded reachable-code discovery for original U5.1 CRT startup."""
from struct import unpack_from
from pathlib import Path
from functools import lru_cache
import hashlib
import json
import os
import subprocess
import lift

ENTRY = 0xF17D46
CHECKPOINT = 0xF17BD9
TRANSLATED_STARTUP_EXECUTION_BUDGET = int(
    os.environ.get('OLDFRAME_TRANSLATED_STARTUP_BUDGET', '1048576'), 0)
if not 524288 <= TRANSLATED_STARTUP_EXECUTION_BUDGET <= 16777216:
    raise ValueError(
        'OLDFRAME_TRANSLATED_STARTUP_BUDGET must be between 524288 and 16777216')
STARTUP_DISCOVERY_INSTRUCTION_LIMIT = int(
    os.environ.get('OLDFRAME_STARTUP_DISCOVERY_LIMIT', '65536'), 0)
if not 16384 <= STARTUP_DISCOVERY_INSTRUCTION_LIMIT <= 1048576:
    raise ValueError('OLDFRAME_STARTUP_DISCOVERY_LIMIT must be between 16384 and 1048576')
SEH_READY = 0xF17BE5
PE_READY = 0xF17C4D
HEAP_READY = 0xF17C52
TLS_RESOLVED = 0xF22F41
POINTERS_READY = 0xF22FA5
LOCKS_READY = 0xF22FAA
THREAD_SLOT_READY = 0xF22FCD
THREAD_ALLOCATED = 0xF22FE1
THREAD_READY = 0xF17C63
FILE_TABLE_READY = 0xF21E42
STOPS = {0xF23011, 0xF23016, 0xF17C56, 0xF22EB4, 0xF17C67,
         # The nonzero 01359DB0 callback arm remains a runtime boundary; the
         # verified zero arm returns normally from __cinit.
         # __cinit failure exits through _amsg_exit; the successful startup
         # fixture proceeds directly to __wincmdln.
         0xF207FF, 0xF17CCB, 0xCADF10, 0xF17CF3,
         # The verified job-name lookup misses; its indirect assertion path is
         # retained as an explicit runtime boundary.
         0xC3D37D, 0xC6BD0D, 0xC6BD6E, 0xCB0AE3, 0xCB0B44,
         0xD5DECD,
         # The job-name lookups are expected to miss in the startup fixture.
         # Keep their indirect assertion handlers as explicit untaken paths.
         0x512C43, 0x512CA4,
         # EncodeSampleJob lookup is expected to miss; the assertion callback
         # and already-initialized guard return remain explicit variants.
         0x69A83D,
         # Untaken variants in the general string search and u32-vector
         # insertion helpers remain separately testable boundaries.
         0x4B481C, 0x512A60, 0x512C68, 0x512CC9,
         # Capacity variants not taken by the current registration fixture.
         0x512D5C, 0x512D9E, 0x5D2D16,
         0x69A862, 0x69A8CD, 0x69A916,
         # The completed first registration group takes growth for its final
         # descriptor append and spare capacity for the static-table append.
         0x6C5F13, 0x6C5F56,
         # Later registration fixtures take the opposite capacity arms:
         # 004BF010 grows, while 0091FE80 and 00B4C1F0 have spare capacity.
         0x4BF0C6, 0x91FEDA, 0xB4C2FE,
         # 0095B0A0 grows its descriptor vector and has spare capacity for its
         # static table. 009FF2D0 has spare capacity; its growth remains a
         # fixture-untaken variant. A later group now exercises its guard return.
         0x95B147, 0x95B189, 0x9FF580,
         # 00C3D340 grows the shared job vector in the fixture; its
         # spare-capacity return remains a separate variant.
         0xC3D3A2,
         # 00C6BCD0 grows the first job-vector insert and has spare capacity
         # for the second; retain their opposite arms and guard return.
         0xC6BD32, 0xC6BDBC, 0xC6BDDE,
         # 00CB0A70 grows the first job-vector insert and uses spare capacity
         # for the second job, named descriptor, and static-table appends.
         0xCB0B08, 0xCB0B82, 0xCB0BD0, 0xCB0C06,
         # 00D5DE90 has spare job-vector capacity in this fixture; retain its
         # growth arm and initialized guard return as explicit boundaries.
         0xD5DF1B, 0xD5DF3D,
         # 00DD8C00 grows its named descriptor append and has spare capacity
         # while processing the static descriptor table.
         0xDD8F0F, 0xDD8F56,
         # 00DCF660 repeats fourteen job-vector insertions. Preserve the
         # opposite capacity arm for each observed insert and its guard return.
         0xDCF6C2, 0xDCF73A, 0xDCF799, 0xDCF7F8, 0xDCF83E,
         0xDCF8B6, 0xDCF915, 0xDCF974, 0xDCF9D3, 0xDCFA32,
         0xDCFA78, 0xDCFAF0, 0xDCFB4F, 0xDCFBAE, 0xDCFBBF,
         # Guarded no-op return and the next registration-group call.
         # First registry insertion starts empty; spare-capacity behavior is
         # admitted when the next descriptor reaches the same helper.
         
         # Untaken vector-insert variants for the first empty-table growth:
         # existing capacity, 1.5x capacity, old-buffer release, and the
         # allocator's 16-byte-alignment specialization.
         0x57BEF0, 0x417F49,
         # The fixture's linked descriptor append starts with a full vector;
         # retain the spare-capacity arm as an explicit later variant.
         0x420AF8,
         # STARTUPINFO supplied-show-window variant; the fixture uses SW_SHOWDEFAULT.
         0xF17CDD,
         # WinMain command-line option alternatives not selected by the
         # deterministic command line: the first/second/third option matches,
         # owned temporary-string cleanup, and the alternate factory.
         0x4011FF, 0x401239, 0x40126A, 0x4012B0, 0x4012F7, 0x401314,
         # Byte-string search variants not selected by the current command
         # line: scan continuation, longer match, one-byte/empty needles,
         # successful multi-byte match, and the one-byte optimized helper.
         0xF177A7, 0xF177C7, 0xF177F9, 0xF17800,
         # 00CB8FC0 success-path variants: assertion callback after a failed
         # completion-port creation and three allocation-failure throw paths.
         0xCB8FF4, 0xCB916A, 0xCB917F, 0xCB9194,
         # Entry to the constructed object's first virtual setup wrapper.
         0xCB1C60,
         # 00CB8BC0 assertion branches and the first successful API boundary.
         0xCB8BD0, 0xCB8BFB, 0xCB8C14, 0xCB8C5F, 0xCB8CC5,
         # Continue only after the engine-core child itself has returned.
         0xD473F4,
         # Rich-edit load failure diagnostics remain an explicit variant.
         0xCB8C83,
         # Existing-instance assertion path in the engine-core initializer.
         0xCAD481,
         # Engine-path assertion traps remain explicit failure variants.
         0x41B2B7, 0x41B392, 0x41818C, 0x4181D0, 0x4184D2,
         0x4405E9, 0x440619, 0x4403B5,
         # Untaken engine-path assertion, API-failure, capacity, and return
         # variants remain bounded until their own fixtures are admitted.
         0x41817D, 0x4181C1, 0x418279,
         # These continuations require their translated child to return. The
         # current checkpoints intentionally stop inside that child, so do not
         # claim coverage of the caller tails yet.
         0x43FD9B, 0x440394, 0x4403A6, 0x4405DA, 0x440605,
         0x440627, 0xCAD471,
         # UTF-8 conversion grows once from inline storage in the verified
         # path; later reallocation remains an explicit alternative boundary.
         0x415310,
         # The verified global path owns ordinary capacity; lazy materializing
         # of shared (-1 capacity) strings remains an alternative boundary.
         0x415640,
         # Engine-path helpers have verified growth/copy behavior for the
         # startup fixture. Keep their empty/shared-string, spare-capacity,
         # cleanup, and alternate normalization blocks explicit until focused
         # variants exercise them; do not count decoded-but-untaken blocks.
         0x41540A, 0x4154A7, 0x4154E6, 0x4154F4, 0x41552E, 0x41553C,
         0x415C1F, 0x415CB6, 0x415CEB,
         0x4162AD, 0x416324, 0x416695, 0x41677A,
         0x4182C0, 0x41834D, 0x41836A, 0x418382, 0x4183E4,
         0x4184AC, 0x4184C3, 0x418500,
         0x41B247, 0x41B291, 0x41B2A8, 0x41B2F0,
         0x41B36D, 0x41B383, 0x41B3CB,
         # Locale-dependent slow path of CRT isspace; the initialized startup
         # fixture takes the translated ctype-table fast path.
         0xF199BB,
         # Append helper reached while formatting the first parsed token.
         0x416F10,
         # Engine-path availability check reached by the writability probe.
         0x444750,
         # First-token insertion helper reached before that append path.
         # Its first dependency is the reusable CRT case-insensitive compare.
         # Locale and invalid-parameter alternatives remain explicit; startup
         # reaches the ASCII comparison child.
         0xF1A754, 0xF1916A, 0xF1A94E,
         # Existing mutex / GetLastError failure cleanup and its assertion.
         0xCAD4E9,
         # TLS setup failure assertion callback.
         0xCAD555,
         0x417FD7, 0x41800F, 0x418055, 0x41805D,
         # Resolver fallback and activation failure arms are not taken by the
         # deterministic successful startup fixture.
         0x418033, 0x418DA8, 0xCB2873,
         0x418AF1, 0x418B51, 0x418C12, 0x418D12,
         0x418B21,
         0x418D6B, 0x418D7E, 0x418DDB,
         # Activation-context cleanup error preservation is admitted as a
         # separate variant; the successful startup path skips these calls.
         0xCA610B, 0xCA6149, 0xCB28E8, 0xCB2922,
         # Cached DeactivateActCtx avoids these repeated resolver arms.
         0xCA6123, 0xCB28FC,
         0x401333,
         # The factory allocation-failure return and continuation after the
         # first virtual setup call are not taken by the current bounded path.
         0xCA912F, 0x6C4839,
         # __wincmdln fixture variants not yet admitted: uninitialized ctype,
         # missing process command line, quoted executable name, and DBCS lead.
         0xF22697, 0xF226A6, 0xF226BD, 0xF226D4,
         # Multimedia timer API failure diagnostics use the installed indirect
         # assertion callback; the deterministic fixture exercises success.
         0x41CDAD, 0x41CDD0,
         # First-call timing fixture: initialization is already seeded in
         # 01317F10; repeated callback replacement is a later runtime variant.
         0x41D070, 0x4171DF,
         0xF17C80, 0xF17CA6, 0xF17CB7, 0xF209A8, 0xF22026, 0xF22A8A,
         0xF22AA2, 0xF22A11, 0xF22506, 0xF22357, 0xF20706, 0xF26291, 0xF262C9,
         0xF262B1, 0xF262F5,
         0xF227F4, 0xF22823, 0xF22872, 0xF22896, 0xF228A2, 0xF228CC,
         0xF22908, 0xF2292B, 0xF229A6,
         0xF227A0, 0xF227B7, 0xF1A8FC,
         0xF226F1, 0xF22704, 0xF22707,
         0xF17A06, 0xF17A24, 0xF17A3D, 0xF17A90, 0xF182D6,
         0xF18265, 0xF182AA,
         0x423B34,
         0x423AD7,
         # Untaken allocation-failure and heap-string cleanup arms in the
         # constructor 2145-2213 batch.
         0x108ECD7, 0x108ECEC, 0x108EDA7, 0x108EDBC,
         0x108EE59, 0x108EEF9,
         0x1090057, 0x109006C, 0x1090127, 0x109013C,
         0x10911DA,
         0x10676F3,
         0x10683E3,
         0x106847C,
         0x1068949,
         0x10689E9,
         0x1068ABC,
         0x1068B8C, 0x1068C5C, 0x1068D2C, 0x1068DFC,
         0x1068F39, 0x1069089, 0x106915C,
         0x106922C,
         0x106937C, 0x106939D, 0x106944C, 0x106946D,
         0x1069629, 0x10696C9,
         0x1069A89,
         0x43EDFE, 0x43EE1F, 0x43EE08, 0x43EE43, 0x43EE6C, 0x43EECE, 0x43EEE9,
         0x422CB1, 0x422D2F,
         0x41D209,
         0x479174, 0x47919F,
         0x4A5244, 0x4A527E,
         0x106BD43,
         0x106CD3B,
         0x106CD9A,
         0x106D8C7, 0x106D8DC, 0x106D8FD,
         0x106D997, 0x106D9AC, 0x106D9CD,
         0x106DA67, 0x106DA7C, 0x106DA9D,
         0x106DD09,
         0x106E059, 0x106E0F9,
         0x106E1CC,
         0x106E1B7,
         0x106E287, 0x106E29C,
         0x106E447, 0x106E45C,
         0x106E517, 0x106E52C,
         0x106E5E7, 0x106E5FC,
         0x106E6B7, 0x106E6CC,
         0x106E787, 0x106E79C,
         0x106E857, 0x106E86C,
         0x106E909, 0x106E92A, 0x106E9A9, 0x106E9CA,
         0x106EAA9, 0x106EB49, 0x106EBE9, 0x106EC89, 0x106EDC9,
         0x106EE87, 0x106EF57, 0x106F027, 0x106F0F7,
         0x106F1C7, 0x106F297,
         0x106EE9C, 0x106F03C, 0x106F10C, 0x106F1DC,
         0x106F367, 0x106F437, 0x106F507, 0x106F5D7,
         0x106F6A7, 0x106F777,
         0x106F37C, 0x106F44C, 0x106F5EC, 0x106F6BC, 0x106F78C,
         0x106F9B7, 0x106FA87, 0x106FDB7,
         0x106F9CC, 0x106FA9C, 0x106FC09, 0x106FCA9, 0x106FDCC,
         0x106FE87, 0x106FF57, 0x1070027,
         0x106FE9C, 0x106FEBD, 0x106FF6C, 0x106FF8D,
         0x107003C, 0x107024A,
         0x1070443,
         0x1071917, 0x1071C97,
         0x1071499, 0x1071539, 0x10715D9, 0x1071679,
         0x1071719, 0x10717B9, 0x1071859,
         0x107192C, 0x107194D, 0x1071CAC, 0x1071CCD,
         0x1071D67,
         0x1071D7C, 0x1071D9D, 0x1071E19, 0x107237A, 0x10723CA,
         0x1072AD7, 0x1072BA7, 0x1072C77, 0x1073017,
         0x1072AEC, 0x1072BBC, 0x1072C8C, 0x1072CAD,
         0x1072D29, 0x1072DC9, 0x1072EB9, 0x1072F59,
         0x107302C, 0x107304D,
         0x10731A4,
         0x1073B37, 0x1073B4C,
         0x1073C07, 0x1073D27, 0x1073DF7, 0x1073EC7, 0x1073F97,
         0x1073C1C, 0x1073D3C, 0x1073E0C, 0x1073E2D,
         0x1073EDC, 0x1073FAC,
         0x1074049, 0x10740E9, 0x1074189, 0x1074229,
         0x1074337, 0x1074547, 0x1074617,
         0x107434C, 0x10743E9, 0x107455C, 0x107462C,
         0x10746C9, 0x1074989,
         0x1074D77, 0x1074E47, 0x10751B7, 0x1075287,
         0x1074D8C, 0x1074E5C, 0x1074EF9, 0x1074F99,
         0x10751CC, 0x107529C,
         0x1075357, 0x1075427, 0x10754F7, 0x10755C7,
         0x1075697, 0x1075767, 0x1075837, 0x1075907,
         0x10759D7, 0x1075AA7, 0x1075D57,
         0x107536C, 0x107543C, 0x107545D, 0x107550C,
         0x10755DC, 0x10756AC, 0x107577C, 0x107584C,
         0x107591C, 0x10759EC, 0x1075ABC, 0x1075B59,
         0x1075C99, 0x1075D6C, 0x1075E09, 0x1075EA9,
         0x1076967,
         0x10766C9, 0x1076769, 0x1076809, 0x10768A9, 0x107697C,
         0x1076AB9,
         0x1076DD7, 0x1076DEC, 0x1076E0D,
         0x1076EA7, 0x1076EBC, 0x1076EDD, 0x107707A,
         0x10774DA, 0x107752A,
         0x1077BC7, 0x1077BDC, 0x1077BFD,
         0x1077C97, 0x1077CAC, 0x1077CCD,
         0x1077D49, 0x1077DE9, 0x1077F97, 0x1077FAC,
         0x1078067, 0x107807C, 0x1078137, 0x107814C,
         0x1078207, 0x107821C, 0x107823D, 0x10782B9, 0x1078359,
         0x10783F9, 0x1078499, 0x10785D9, 0x1078679,
         0x10787D7, 0x10787EC, 0x10788A7, 0x10788BC,
         0x1078B67, 0x1078B7C,
         0x1078C37, 0x1078C4C, 0x1078CE9,
         0x107AFEA,
         0x107B03A,
         0x107B5A7, 0x107B5BC, 0x107B5DD,
         0x107B677, 0x107B68C, 0x107B6AD,
         0x107B747, 0x107B75C,
         0x107B817, 0x107B82C,
         0x107B8E7,
         0x107BF2A,
         0x107C187, 0x107C19C,
         0x107C257, 0x107C26C,
         0x9AFD92, 0x9AFDA7, 0x9AFDBC,
         0x9AFDD1, 0x9AFDE6, 0x9AFDFB,
         0x988798,
         0x98A677, 0x98A695, 0x98A6F7, 0x98A755,
         0x107C32A, 0x107C376, 0x107C3B8, 0x107C3FA,
         0x107C43C, 0x107C47E, 0x107C4C6, 0x107C508,
         0x107C54A, 0x107C58C, 0x107C5CE, 0x107C616, 0x107C658,
         0x107C6AA, 0x107C6F6, 0x107C738, 0x107C7BC, 0x107C7FE,
         0x107C846, 0x107C888, 0x107C8CA, 0x107C90C, 0x107C94E,
         0x107C996, 0x107C9D8, 0x107CA1A, 0x107CA5C, 0x107CA9E,
         0x107CAE6, 0x107CB28, 0x107CB6A, 0x107CBAC, 0x107CBEE,
         0x107CC36, 0x107CC78, 0x107CCBA, 0x107CCFC, 0x107CD3E,
         0x107CD86, 0x107CDC8, 0x107CE0A, 0x107CE4C,
         0x107CF5F,
         0x107CFDA, 0x107D026, 0x107D068, 0x107D0AA, 0x107D0EC,
         0x107D12E, 0x107D176, 0x107D1B8, 0x107D1FA, 0x107D23C,
         0x107D27E, 0x107D2C6, 0x107D308, 0x107D34A, 0x107D38C,
         0x107D3CE, 0x107D416, 0x107D458, 0x107D49A, 0x107D4DC,
         0x107D51E, 0x107D566, 0x107D5A8, 0x107D5EA, 0x107D62C,
         0x107E139,
         0x107E339, 0x107E35A,
         0x107E3D9,
         0x107E479, 0x107E49A,
         0x107E537, 0x107E54C,
         0x107E607, 0x107E61C,
         0x107E6D7, 0x107E6EC,
         0x107E9E7, 0x107E9FC, 0x107EA1D,
         0x107EAB7, 0x107EACC, 0x107EAED,
         0x107F257, 0x107F26C,
         0x107F327, 0x107F33C,
         0x107F3F7, 0x107F40C, 0x107F42D,
         0x107F4A9,
         0x107F689,
         0x107F747, 0x107F75C, 0x107F77D,
         0x107F817, 0x107F82C, 0x107F84D,
         0x107F8E7, 0x107F8FC,
         0x107FA57, 0x107FA6C,
         0x107FB27, 0x107FB3C,
         0x10801F7, 0x108020C,
         0x10802C7, 0x10802DC,
         0x1080397, 0x1080467, 0x1080537, 0x108054C,
         0x10805E9, 0x1080689, 0x10807C9, 0x1080869,
         0x1080AC7, 0x1080ADC,
         0x1080B97, 0x1080BAC,
         0x1080C49, 0x1080CE9,
         0x1080E99, 0x1080F39, 0x1080FD9, 0x1081079,
         0x10812A9,
         0x1081929,
         0x10819E7, 0x10819FC, 0x1081A1D,
         0x1081AB7, 0x1081ACC, 0x1081AED,
         0x1081BD7, 0x1081BEC,
         0x1081CA7, 0x1081CBC,
         0x1081D77, 0x1081D8C,
         0x1081E47, 0x1081E5C,
         0x10825B7, 0x10825CC,
         0x1082937, 0x108294C,
         0x10829E9, 0x1082A89, 0x1082B29,
         0x1082E47, 0x1082E5C,
         0x1082F17, 0x1082F2C,
         0x1083109,
         0x1083217, 0x108322C, 0x108324D,
         0x10832E7, 0x10832FC, 0x108331D,
         0x1083399, 0x10833BA,
         0x1083439, 0x108345A,
         0x10834D9, 0x10834FA,
         0x1083579, 0x10836B9, 0x1083759, 0x10837F9,
         0x10838B7, 0x10838CC,
         0x1083987, 0x108399C,
         0x1083A57, 0x1083A6C,
         0x1083B27, 0x1083B3C,
         0x1083CE7, 0x1083CFC,
         0x1083FA7, 0x1083FBC,
         0x10840C9,
         0x1084227, 0x108423C, 0x108425D,
         0x10842F7, 0x108430C, 0x108432D,
         0x10843C7, 0x10843DC,
         0x10844E7, 0x10844FC,
         0x10845B7, 0x10845CC,
         0x1084669,
         0x1084A97, 0x1084AAC,
         0x1084B67, 0x1084B7C,
         0x1084E57, 0x1084E6C,
         # Untaken allocation failures and heap-string cleanup, constructors 1601-1650.
         0x10865E7, 0x10865FC, 0x1086787, 0x108679C,
         0x10867BD, 0x1086A69, 0x1086B27, 0x1086B3C,
         0x1086BF7, 0x1086C0C, 0x1086CC7, 0x1086CDC,
         0x1086DE7, 0x1086DFC, 0x1086E1D, 0x1086EB7,
         0x1086ECC, 0x1086EED, 0x1086F87, 0x1086F9C,
         0x1087057, 0x108706C, 0x1087127, 0x108713C,
         0x10871F7, 0x108720C, 0x10872C7, 0x1087397,
         0x1087467, 0x108747C, 0x1087537, 0x108754C,
         0x1087607, 0x10876D7, 0x10876EC, 0x1087789,
         0x1087829, 0x1087969, 0x1087A09, 0x1087AA9,
         # Untaken allocation failures and heap-string cleanup, constructors 1651-1886.
         0x1087B49, 0x1087EC7, 0x1087EDC, 0x1087F97, 0x1087FAC,
         0x1088067, 0x108807C, 0x1088119, 0x10882C7, 0x10882DC,
         0x1088397, 0x10883AC, 0x1088449, 0x1088577, 0x108858C,
         0x10885AD, 0x1088647, 0x108865C, 0x108867D, 0x1088717,
         0x108872C, 0x108874D, 0x10887E7, 0x10887FC, 0x108881D,
         0x10888B7, 0x10888CC, 0x1088987, 0x108899C, 0x1088A57,
         0x1088A6C, 0x1088B27, 0x1088B3C, 0x1088BD9, 0x1088C79,
         0x1088D19, 0x1088DB9, 0x1088E59, 0x1088EF9, 0x1088F99,
         0x1089777, 0x108978C, 0x1089847, 0x108985C, 0x108B6DA,
         0x108B72A, 0x108B77A,
         # Default ServerStartupArgs destructor: empty vectors, shared defaults,
         # and inline small string make these cleanup branches untaken.
         0x915633, 0x91564D, 0x915667, 0x915683,
         0x91569C, 0x9156B1, 0x9156CA, 0x9156E0, 0x9156E6,
         # Empty source vectors skip allocation and element copying.
         0x81D2A8, 0x422F48,
         # Inline small-string cleanup is untaken in constructors 1893-1986.
         0x108CF9A, 0x108CFEA,
         0x108D2BA,
         0x1067529,
         # 00420BC0 paired-vector insertion variants not taken by the first
         # observed growth: capacity available and the alternate 1.5x
         # capacity selection.
         0x420BF0,
         # The paired-record appends in 00420D70 and 00654C00 are full in the
         # verified fixture and take their growth arms.
         0x654C63,
         0xF2D4F3, 0xF1A754, 0xF303A5, 0xF303E3, 0xF21D4B, 0xF22AC4,
         0xF21E59, 0xF21F70}
COOKIE = 0x1310B30
# Function roots admitted by a conservative control-flow scan. Direct callees
# remain explicit execution boundaries until they are promoted to this set.
PRODUCTION_ONLY_ROOTS = (0xF180B1, 0xF18111, 0xF25852, 0xF256B8, 0xF18C3A, 0xF19300,
                         0xF196D0, 0xF1ABF0,
                         0xF227C4, 0xF22B2E, 0xF22C70, 0xF22CE9,
                         0xF2521F, 0xF253AF, 0xF25453, 0xF254CF, 0xF25BA9, 0xF25D90,
                         0xF26470, 0xF264B0, 0xF26500, 0xF26890, 0xF28C15,
                         0xF307CD, 0xF30820, 0xF31D2E, 0xF31E15)
FIXTURE_IMPORTS = {0xF25852: ('initialize_ctype', 0)}
AUTO_FUNCTION_ROOTS = (
    *PRODUCTION_ONLY_ROOTS,
    0x6C5A20, 0x5B4520, 0x420AC0, 0x4209A0, 0x420D40, 0x57BEC0,
    0x417F40, 0x417F80,
    0x478590, 0x477620, 0x4760A0, 0x4745F0, 0x473DC0, 0x473DD0,
    0x473DB0, 0x473550, 0x4240C0, 0x46FD00, 0x46E9F0, 0x4251D0,
    0x45CB10, 0x459170, 0x455680, 0x455660, 0x455620, 0x455610,
    0x455650, 0x455640, 0x455630, 0x455670,
    0x5B44A0, 0x5C8B00, 0x5C6650, 0x5C65A0, 0x5BF1D0, 0x5BEA90,
    0x5BCCF0, 0x5BAEA0, 0x5BA250, 0x5B5AA0, 0x5B4550,
    0x4B8360, 0x4BD150, 0x4BCB80, 0x4B86A0,
    0x401560, 0x4051B0, 0x403020, 0x402B00, 0x402150, 0x402070,
    0x654C00, 0x654BA0, 0x668EF0, 0x668EE0, 0x654CD0, 0x654CC0,
    0x6741A0, 0x66ED30, 0x65FB90, 0x420D70,
    0x420BC0, 0x420CA9, 0xC69170, 0x575130,
    0x5EE220, 0x5EE060,
    0x6280B0, 0x627CA0, 0x627AA0, 0x606290, 0x626DD0, 0x626430,
    0x6250B0, 0x624EB0, 0x624A60, 0x624A50, 0x621E30, 0x61FA20,
    0x61CE00, 0x61B140, 0x61AB60, 0x606270, 0x616F20, 0x616EE0,
    0x5F5E50, 0x5F64A0, 0x5F5630, 0x616C70, 0x616C60, 0x5F5620,
    0x616B50, 0x611F70, 0x5EF480, 0x5EF440, 0x5EF450, 0x5EF470,
    0x5EF490, 0x5EF460, 0x610620, 0x60FB70, 0x60FB60, 0x60FB50,
    0x512C00, 0x4B47E0, 0x512A30, 0x5126C0, 0x4BF010, 0x4BEEB0,
    0xC3CE8B, 0xC3CE91, 0xC3CE9D, 0xC3CEA3, 0xC3CEEF,
    0x4014BF, 0x4014C5, 0x4014CB, 0x4014D1, 0x4014D7, 0x4014E3,
    0x401513,
    0xD7F4C0, 0xC3D340, 0xC6BCD0, 0xF132E0,
    0xCB0A70, 0xCB0730, 0xCA52D0, 0xCA5240, 0xD5DE90,
    0xDD8C00, 0xDD8600, 0xDCF660,
    0x4011C7, 0xF17780, 0xCA9110, 0xCB8FC0, 0xD489D0, 0xCAD1A0,
    0x6C4800, 0x6C4820, 0x41D100, 0x445C60, 0x418A00, 0xCB8BC0,
    0xCB2820, 0x418D60, 0x418B60, 0x417FC0, 0x418AD0, 0x418B30,
    0x418D53, 0x418B00, 0xCA6060, 0xCA60FA, 0xCB28D2, 0xD473E0,
    0xCAD420, 0x41B3F0, 0x41B200, 0x418530, 0x418160, 0xCA5230,
    0x43FD90, 0x4405D0, 0x440350, 0x415BE0, 0x415400,
    0x443BB0, 0x416680, 0x416770, 0x4154A0, 0x416470, 0x4162A0,
    0x43FEB0, 0x421880, 0xCAD0A0, 0x41A2B0, 0xF19A0C, 0x415DE0,
    0x41A180,
    0xF1922A,
    0xF19131,
    0xF18AD6,
    0x419FA0,
    0xB4C1F0, 0xB4B950, 0x91FE80, 0x91FDB0,
    0x9FF2D0, 0x9FEBB0, 0x95B0A0, 0x95AFC0,
    0x69A800, 0x69A760, 0x6B7E80, 0x69AB60, 0x5D2C90, 0x6C4960,
    0x6C5A78,
)
AUTO_FUNCTION_BYTE_LIMIT = 0x4000
TRANSLATED_UNVERIFIED = {
    # Empty-input and multibyte alternatives in the translated UTF-8 helper.
    # Current startup fixtures execute its ASCII path only.
    0x43FEC3, 0x43FEC5, 0x43FEC7, 0x43FECB, 0x43FECD, 0x43FED0,
    0x43FED2, 0x43FED5, 0x43FF1B, 0x43FF1D, 0x43FF20, 0x43FF23,
    0x43FF25, 0x43FF28, 0x43FF29, 0x43FF2A, 0x43FF2C,
    # Caller continuation is generated, but the latest checkpoint stops at the
    # command-setup child entry before that child can return.
    0xCAD575, 0xCAD578, 0xCAD57D,
}
# Whole parser functions were admitted automatically before every alternate
# branch had a differential fixture. Only discovered instructions inside these
# ranges are exempt; executed addresses are still counted as verified.
TRANSLATED_UNVERIFIED_RANGES = (
    (0x419FA0, 0x41B04B),
    (0xF18AC0, 0xF19A3A),
)
VERIFIED_RETURNING_CALL_SITES = {
    # These parser call sites have verified returns even though uncommon
    # logging/allocation branches in their shared callee remain unresolved.
    0x41A6A0, 0x41A6C4, 0x41A6E8, 0x41A708, 0x41A728,
    0x41A7FE, 0x41A881, 0x41A8A8, 0x41A8CF, 0x41AA26,
    0x41AA4D, 0x41AAD0, 0x41AAF7, 0x41AB1E, 0x41ABCF,
    # The initialized-state path probe at 00419FA0 returns here.
    0x41AE5A,
}
AUTO_FUNCTION_ENDS = {0x6C5A78: 0x6C5F03, 0xC3CE8B: 0xC3CE91,
                      0xC3CE91: 0xC3CE9D, 0xC3CE9D: 0xC3CEA3,
                      0xC3CEA3: 0xC3CEEF, 0x4014BF: 0x4014C5,
                      0x4014C5: 0x4014CB, 0x4014CB: 0x4014D1,
                      0x4014D1: 0x4014D7, 0x4014D7: 0x4014E3,
                      0x4014E3: 0x401513, 0x401513: 0x401557,
                      0x4011C7: 0x401333, 0xCA9110: 0xCA9132,
                      0xCB8FC0: 0xCB916A, 0xCB8BC0: 0xCB8CC5,
                      0xCB2820: 0xCB292A, 0x418D60: 0x418DDB,
                      0x418B60: 0x418D53, 0x417FC0: 0x41805B,
                      0x418AD0: 0x418AFB, 0x418B30: 0x418B5B,
                      0x418D53: 0x418D5F, 0x418B00: 0x418B2B,
                      0xCA6060: 0xCA6151, 0xCA60FA: 0xCA6151,
                      0xCB28D2: 0xCB292A, 0xD473E0: 0xD4744F,
                      0xCAD420: 0xCADF03, 0x41B3F0: 0x41B404,
                      0x41B200: 0x41B3F0, 0x418530: 0x418544,
                      0x418160: 0x41852A, 0xCA5230: 0xCA5236,
                      0x43FD90: 0x43FDDC, 0x4405D0: 0x44063B,
                      0x440350: 0x4403BA, 0x415BE0: 0x415D33,
                      0x415400: 0x415452, 0x443BB0: 0x443BBE,
                      0x416680: 0x4166F9, 0x416770: 0x4167D4,
                      0x4154A0: 0x41557C, 0x416470: 0x4164BA,
                      0x4162A0: 0x416373, 0x43FEB0: 0x43FF5F,
                      0x421880: 0x4218AC, 0xCAD0A0: 0xCAD19C,
                      0x41A2B0: 0x41B04B, 0xF19A0C: 0xF19A3A,
                      0x415DE0: 0x415DFC, 0x41A180: 0x41A2B0,
                      0xF1922A: 0xF19271, 0xF19131: 0xF1916A,
                      0xF18AD6: 0xF18B8E, 0x419FA0: 0x41A155}
AUTO_FACTORY_BATCH_ROOTS = (0x5126C0, 0x69A760, 0x5D2CB0, 0x6C4960,
                            0x6C5A78, 0x4BEEB0, 0xB4B950, 0x91FDB0,
                            0x95AFC0, 0x95B0F8, 0x9FEBB0, 0x9FF340,
                            0xC3CED3, 0xD7F4F2, 0xC3D3B9, 0xC6BDAA,
                            0xF13307, 0xCA5240, 0xCB0730, 0xCB0B99,
                            0xD5DF09, 0xDD8600, 0xDD8C7C)
AUTO_FACTORY_BATCH_ENDS = {
    0x5D2CB0: 0x5D2CEC, 0x6C5A78: 0x6C5F03,
    0x95B0F8: 0x95B131, 0x9FF340: 0x9FF559,
    0xC3CED3: 0xC3CEEB, 0xD7F4F2: 0xD7F52E,
    0xC3D3B9: 0xC3D3C5, 0xC6BDAA: 0xC6BDB6,
    0xF13307: 0xF13313, 0xCB0B99: 0xCB0BAA,
    0xD5DF09: 0xD5DF15, 0xDD8C7C: 0xDD8EF9,
}
AUTO_FACTORY_REGISTRARS = {
    0x6C5A78: (0x420D70,), 0x95B0F8: (0x420D70,),
    0x9FF340: (0x420D70,), 0xCB0B99: (0x420D70,),
    0xDD8C7C: (0x420D70,),
}
AUTO_ASSERTION_FUNCTIONS = (0xDCF660,)

def automatic_untaken_assertion_stops(image, roots=AUTO_ASSERTION_FUNCTIONS):
    """Find validated fixture-untaken indirect assertion arms in repetitive groups."""
    base, sections = lift.pe_sections(image)
    decoder = lift.Cs(lift.CS_ARCH_X86, lift.CS_MODE_32)
    decoder.detail = True

    def decode_one(pc):
        section = next((s for s in sections if s[0] <= pc-base < s[0]+s[1]), None)
        if section is None:
            raise ValueError(f'assertion scan reached unmapped address {pc:#x}')
        rva, size, offset = section
        file_offset = offset + pc-base-rva
        body = image[file_offset:file_offset+min(15, rva+size-(pc-base))]
        insn = next(decoder.disasm(body, pc, count=1), None)
        if insn is None:
            raise ValueError(f'incomplete assertion-scan instruction at {pc:#x}')
        return insn

    stops = set()
    for root in roots:
        pc, instructions = root, []
        for _ in range(AUTO_FUNCTION_BYTE_LIMIT):
            insn = decode_one(pc)
            instructions.append(insn)
            pc += insn.size
            if insn.mnemonic == 'ret':
                break
        else:
            raise ValueError(f'assertion scan budget exceeded at {root:#x}')
        for index, insn in enumerate(instructions):
            indirect_assert = (
                insn.mnemonic == 'call' and len(insn.operands) == 1
                and insn.operands[0].type == lift.X86_OP_MEM
                and insn.operands[0].mem.disp == 0x128D438)
            if not indirect_assert:
                continue
            if index < 1 or index + 3 >= len(instructions):
                raise ValueError(f'incomplete indirect assertion pattern at {insn.address:#x}')
            before, test, branch, trap = (
                instructions[index-1], instructions[index+1],
                instructions[index+2], instructions[index+3])
            valid = (before.mnemonic == 'push' and test.mnemonic == 'test'
                     and test.op_str == 'eax, eax' and branch.mnemonic in ('je', 'jz')
                     and trap.mnemonic == 'int3')
            if not valid:
                raise ValueError(f'unknown indirect assertion pattern at {insn.address:#x}')
            stops.add(before.address)
    return stops

def startup_stops(image):
    return set(STOPS) | automatic_untaken_assertion_stops(image)

def automatic_factory_roots(image, batch_roots=AUTO_FACTORY_BATCH_ROOTS):
    """Find exact two-instruction descriptor factories called by linear batches."""
    base, sections = lift.pe_sections(image)
    decoder = lift.Cs(lift.CS_ARCH_X86, lift.CS_MODE_32)
    decoder.detail = True

    def decode_one(pc):
        section = next((s for s in sections if s[0] <= pc-base < s[0]+s[1]), None)
        if section is None:
            raise ValueError(f'automatic factory scan reached unmapped address {pc:#x}')
        rva, size, offset = section
        file_offset = offset + pc-base-rva
        body = image[file_offset:file_offset+min(15, rva+size-(pc-base))]
        insn = next(decoder.disasm(body, pc, count=1), None)
        if insn is None:
            raise ValueError(f'incomplete automatic factory instruction at {pc:#x}')
        return insn

    factories = set()
    for root in batch_roots:
        registrars = AUTO_FACTORY_REGISTRARS.get(root, (0x420D40,))
        pc = root
        for _ in range(AUTO_FUNCTION_BYTE_LIMIT):
            if pc == AUTO_FACTORY_BATCH_ENDS.get(root):
                break
            insn = decode_one(pc)
            if insn.mnemonic == 'ret':
                break
            if insn.mnemonic in lift.CONDITIONS or insn.mnemonic == 'jmp':
                raise ValueError(f'nonlinear automatic factory batch at {insn.address:#x}')
            if insn.mnemonic == 'call':
                if insn.operands[0].type != lift.X86_OP_IMM:
                    raise ValueError(f'indirect call in automatic factory batch at {insn.address:#x}')
                target = insn.operands[0].imm
                if target not in registrars:
                    first = decode_one(target)
                    second = decode_one(target + first.size)
                    exact_factory = (
                        first.mnemonic == 'mov' and first.op_str.startswith('eax, ')
                        and len(first.operands) == 2
                        and first.operands[0].type == lift.X86_OP_REG
                        and first.reg_name(first.operands[0].reg) == 'eax'
                        and first.operands[1].type == lift.X86_OP_IMM
                        and second.mnemonic == 'ret')
                    if not exact_factory:
                        raise ValueError(
                            f'non-factory call {target:#x} in automatic batch {root:#x}')
                    factories.add(target)
            pc += insn.size
        else:
            raise ValueError(f'automatic factory batch budget exceeded at {root:#x}')
    return tuple(sorted(factories))

def automatic_function_roots(image):
    return tuple(dict.fromkeys(AUTO_FUNCTION_ROOTS + automatic_factory_roots(image)))

# Explicit scope, not a list of individual blocks or call targets.
RANGES = ((ENTRY, ENTRY + 10), (0x401140, 0x4011C7),
          (0x4014A0, 0x4014BF),
          (0xC3CE70, 0xC3CE8B),
          (0x4189F0, 0x4189F5), (0xCA5220, 0xCA522A),
          (0x420960, 0x42099C), (0x420CA9, 0x420D40),
          (0xF1835F, 0xF18386),
          (0xF1A8D5, 0xF1A8FC),
          (0x41CD90, 0x41CDE4),
          (0x41C790, 0x41C79C), (0x417170, 0x4171ED),
          (0xF19271, 0xF192AB), (0x41D060, 0x41D0F4),
          (0x41D5E0, 0x41D633),
          (0xF23039, 0xF230D4),
          (CHECKPOINT, 0xF17CF3), (0xF20787, 0xF2081E),
          (0xF23CB4, 0xF23CD7), (0xF21D70, 0xF21DB5),
          (0xF22AB0, 0xF22AD6), (0xF21DC9, 0xF21E59), (0xF21F5C, 0xF2200E),
          (0xF2301B, 0xF23039), (0xF22EA0, 0xF2301B), (0xF21BBC, 0xF21C06),
          (0xF22BBC, 0xF22C70), (0xF21DB5, 0xF21DC9), (0xF25870, 0xF258FF),
          (0xF21D36, 0xF21D69), (0xF21C5D, 0xF21C74),
          (0xF22053, 0xF2209F), (0xF3038D, 0xF3040F),
          (0xF2200E, 0xF22053), (0xF26278, 0xF2630C),
          (0xF22A19, 0xF22AB0),
          (0xF2295E, 0xF22A19), (0xF227C4, 0xF2295E),
          (0xF22689, 0xF227C4),
          (0xF179F2, 0xF17AA3), (0xF182B1, 0xF182E2),
          (0xF181FB, 0xF182B1), (0xF182E2, 0xF18335),
          (0xF192AB, 0xF192D9), (0xF231D7, 0xF231E7),
          (0xF2615A, 0xF2616A), (0xF22323, 0xF22331),
          (0x10670D0, 0x10670E9),
          (0x10670F0, 0x1067112), (0x421AE0, 0x421B00),
          (0x1067120, 0x1067142),
          (0x1067150, 0x1067175), (0x425060, 0x4250DC),
          (0x1067180, 0x10671C7), (0x10671D0, 0x10671F5),
          (0x1067200, 0x106720C), (0x1067210, 0x1067257),
          (0x1067260, 0x106726A), (0x402B40, 0x402B79),
          (0x1067270, 0x10672B7), (0x10672C0, 0x10672CC),
          (0x10672D0, 0x10672DC),
          (0x10672E0, 0x10912D9), (0x4172E0, 0x41739C),
          (0x102CE00, 0x102CE13),
          (0x43A170, 0x43A20B),
          (0x43F080, 0x43F164),
          (0x9155A0, 0x915615), (0xCAF340, 0xCAF3AF),
          (0x914420, 0x9144E1), (0x915620, 0x9156F7),
          (0x81D280, 0x81D2F0), (0x422F20, 0x422F90),
          (0x9AFC10, 0x9AFE10),
          (0x988790, 0x98886D),
          (0x98A660, 0x98A75A),
          (0x1012050, 0x1012080),
          (0x445C60, 0x445C6F), (0x451550, 0x4515EC),
          (0x451D20, 0x451D70), (0x415F00, 0x415F73),
          (0x45B450, 0x45B4D1),
          (0x479120, 0x4791CC),
          (0x4BF4E0, 0x4BF5CA),
          (0xC60FE0, 0xC610CA),
          (0x4A1A30, 0x4A1A59),
          (0x441B90, 0x441BE1), (0x49DE20, 0x49DE29),
          (0x43ED70, 0x43EF2C), (0x43D3D0, 0x43D413),
          (0x422C70, 0x422CEC), (0x422CF0, 0x422D61),
          (0x48BC20, 0x48BC5C), (0x48BBE0, 0x48BC14),
          (0x423B10, 0x423B6A),
          (0x423AC0, 0x423B0D),
          (0x419DF0, 0x419F96),
          (0x41D1F0, 0x41D209), (0x41D2EF, 0x41D305),
          (0x446700, 0x446739),
          (0x424B60, 0x424BE1), (0x423B70, 0x423BCD),
          (0x4A5160, 0x4A52E6),
          (0x558E30, 0x558E5E),
          (0xF22B05, 0xF22B0E),
          (0xF2071E, 0xF20787), (0xF22AFC, 0xF22B05),
          (0xF2D4E4, 0xF2D4F3), (0xF1A79D, 0xF1A7AC),
          (0xF23D32, 0xF23D41), (0xF2E4AF, 0xF2E4BE),
          (0xF2ABCF, 0xF2ABED), (0xF2E49E, 0xF2E4AF))
# Shared fixture contracts for the native census and the differential harness.
_fixture_imports = json.loads((Path(__file__).resolve().parent / "tools/fixture_imports.json").read_text(encoding="utf-8"))
IMPORTS = {address: (name, slots) for address, name, slots, cdecl in _fixture_imports}
CDECL_IMPORTS = {address for address, name, slots, cdecl in _fixture_imports if cdecl}
del _fixture_imports
XMM_BOUNDARIES = {0xF187A1}
U64_DIV_BOUNDARIES = {0xF19E60}
X87_I64_BOUNDARIES = {0xF18186}
INDIRECT_IMPORTS = {pc: 0x10A70A8 for pc in (0xF22ECA, 0xF22ED7, 0xF22EE4, 0xF22EF1)}
INDIRECT_IMPORTS.update({0xF22F5C: 0x10A72F0})
INDIRECT_IMPORTS.update({pc: 0x10A7284 for pc in (0xF22F77, 0xF22F84, 0xF22F91, 0xF22F9E)})
INDIRECT_IMPORTS[0xF22FBF] = 0x10A7288
INDIRECT_IMPORTS[0xF22FEE] = 0x10A7288
INDIRECT_IMPORTS[0x418A25] = 0x10A70D0
INDIRECT_IMPORTS[0xCB8FE4] = 0x10A711C
INDIRECT_IMPORTS[0xCB8BEB] = 0x10A71A0
INDIRECT_IMPORTS[0xCB8C26] = 0x10A75F8
INDIRECT_IMPORTS[0x417FCD] = 0x10A70B0
INDIRECT_IMPORTS[0x418025] = 0x10A70B0
INDIRECT_IMPORTS[0x418041] = 0x10A70A4
INDIRECT_IMPORTS[0x41804C] = 0x10A70A8
INDIRECT_IMPORTS[0x418BFD] = 0x50050
INDIRECT_IMPORTS[0x418AF9] = 0x50060
INDIRECT_IMPORTS[0x418B59] = 0x50070
INDIRECT_IMPORTS[0x418B29] = 0x50080
INDIRECT_IMPORTS[0x418DCB] = 0x50060
INDIRECT_IMPORTS[0xCB28A8] = 0x50090
INDIRECT_IMPORTS[0xCA6143] = 0x50080
INDIRECT_IMPORTS[0xCB291C] = 0x50080
INDIRECT_IMPORTS[0x4181B7] = 0x10A70BC
INDIRECT_IMPORTS[0x418205] = 0x10A70B8
INDIRECT_IMPORTS[0x41825B] = 0x10A70B4
INDIRECT_IMPORTS[0xCAD4CF] = 0x10A7248
INDIRECT_IMPORTS[0xCAD4DC] = 0x10A70DC
INDIRECT_IMPORTS[0xCAD4F1] = 0x10A70D4
INDIRECT_IMPORTS.update({0x41A065: 0x10A7104, 0x41A06C: 0x10A7118,
                         0x41A0E8: 0x10A7114, 0x41A0FD: 0x10A70D4})
INDIRECT_IMPORT_TARGETS = {0x418041: 0x417FB0}
# The isolation-aware resolver at 00417FC0 accepts a caller-supplied loader
# thunk. Keep the original thunk identity explicit instead of treating every
# loader as GetModuleHandleW.
INDIRECT_IMPORT_VARIANTS = {
    0x418041: {
        0x417FB0: 0x10A70A4,  # GetModuleHandleW
        0x447250: 0x10A70D8,  # LoadLibraryW
    },
}
INDIRECT_IMPORTS[0xF22A61] = 0x10A72C4
INDIRECT_IMPORTS[0xF22A84] = 0x10A72C4
INDIRECT_IMPORTS.update({pc: 0x10A7288 for pc in (0xF18210, 0xF1821D)})
INDIRECT_IMPORTS.update({pc: 0x10A7284 for pc in (0xF18296, 0xF1829E)})
INDIRECT_IMPORTS.update({pc: 0x10A72F8 for pc in (0xF25882, 0xF2588F, 0xF2589C, 0xF258A9, 0xF258B6, 0xF258D2, 0xF258E2, 0xF258F8)})
# A closed, verified set may mix guest functions and host import tokens.
INDIRECT_TARGETS = {0xF22FC1: (0x50000, 0xF22B05)}
INDIRECT_TARGETS[0xF22C87] = (0x50010,)
INDIRECT_TARGETS[0xF22CB6] = (0x50020,)
INDIRECT_TARGETS[0xF22FF0] = (0x50020, 0x10A72F0)
INDIRECT_TARGETS[0xF207A7] = (0xF18111,)
INDIRECT_TARGETS[0xF2077A] = (0xF179F2, 0xF182B1, 0xF192AB, 0xF231D7,
                              0xF25852, 0xF2615A, 0xF22323)
CONSTRUCTOR_TABLE = (0x10A761C, 0x10A99EC)
INDIRECT_TARGETS[0x4A5274] = (0x421860,)
INDIRECT_TARGETS[0x6C4837] = (0xCB8BC0,)
INDIRECT_TARGETS[0x41A10C] = (0x421860,)
INDIRECT_TARGETS[0x6C4847] = (0xCB1C60,)
INDIRECT_TARGETS[0x41B2AD] = (0x421860,)
INDIRECT_TARGETS[0x41B388] = (0x421860,)
INDIRECT_TARGETS[0x418182] = (0x421860,)
INDIRECT_TARGETS[0x4181C6] = (0x421860,)
INDIRECT_TARGETS[0x4184C8] = (0x421860,)
INDIRECT_TARGETS[0x4405DF] = (0x421860,)
INDIRECT_TARGETS[0x44060F] = (0x421860,)
INDIRECT_TARGETS[0x4403AB] = (0x421860,)

def tail_import_lines(target):
    """Emit a tail-import jump with the callee's x86 stack convention."""
    argc = IMPORTS[target][1]
    cleanup = 1 if target in CDECL_IMPORTS else argc + 1
    return [f'r.eax = m.import({target:#x}, r.esp + 4, r.ecx)?;',
            'pc = m.read32(r.esp);', f'r.esp += {cleanup*4};']
DIGEST = '614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae'

def constructor_targets(image, ranges):
    """Read non-null CRT constructor pointers that fall inside bounded lift scope."""
    base, sections = lift.pe_sections(image)
    targets = []
    for slot in range(*CONSTRUCTOR_TABLE, 4):
        rva = slot - base
        section = next((item for item in sections
                        if item[0] <= rva < item[0] + item[1]), None)
        if section is None:
            raise ValueError(f'unmapped constructor slot {slot:#x}')
        section_rva, _, section_offset = section
        offset = section_offset + rva - section_rva
        target = unpack_from('<I', image, offset)[0]
        if target and any(lo <= target < hi for lo, hi in ranges):
            targets.append(target)
    return tuple(dict.fromkeys(targets))

def startup_indirect_targets(image, ranges):
    targets = dict(INDIRECT_TARGETS)
    targets[0xF207EB] = constructor_targets(image, ranges)
    return targets

def translate(insn):
    """Startup arithmetic that can report a guest divide fault to its caller."""
    args = insn.operands
    if insn.mnemonic == 'bsr' and len(args) == 2 and args[0].type == lift.X86_OP_REG:
        value = lift.value(insn, args[1])
        return [f'let value = {value};',
                'r.zero = value == 0;',
                'if value != 0 {',
                lift.store(insn, args[0], '31 - value.leading_zeros()'),
                '}']
    if insn.mnemonic == 'fld' and len(args) == 1 and args[0].type == lift.X86_OP_MEM and args[0].size == 4:
        source = lift.address(insn, args[0].mem)
        return ['r.x87_st1 = r.x87_st0;',
                f'r.x87_st0 = f64::from(f32::from_bits(m.read32({source})));']
    if insn.mnemonic == 'fsincos':
        return ['let (sin, cos) = r.x87_st0.sin_cos();',
                'r.x87_st0 = cos;', 'r.x87_st1 = sin;']
    if insn.mnemonic == 'fstp' and len(args) == 1 and args[0].type == lift.X86_OP_MEM and args[0].size == 4:
        destination = lift.address(insn, args[0].mem)
        return [f'm.write32({destination}, (r.x87_st0 as f32).to_bits());',
                'r.x87_st0 = r.x87_st1;', 'r.x87_st1 = 0.0;']
    if insn.mnemonic == 'fild' and len(args) == 1 and args[0].type == lift.X86_OP_MEM and args[0].size == 8:
        source = lift.address(insn, args[0].mem)
        return ['r.x87_st1 = r.x87_st0;',
                f'r.x87_st0 = m.read64({source}) as i64 as f64;']
    if insn.mnemonic == 'fchs':
        return ['r.x87_st0 = -r.x87_st0;']
    if insn.mnemonic == 'faddp' and insn.op_str == 'st(1)':
        return ['r.x87_st0 = r.x87_st1 + r.x87_st0;', 'r.x87_st1 = 0.0;']
    if insn.mnemonic == 'fmul' and len(args) == 1 and args[0].type == lift.X86_OP_MEM and args[0].size == 4:
        source = lift.address(insn, args[0].mem)
        return [f'r.x87_st0 *= f64::from(f32::from_bits(m.read32({source})));']
    if insn.mnemonic == 'movss' and len(args) == 2:
        destination, source = args
        if destination.type == lift.X86_OP_REG and insn.reg_name(destination.reg).startswith('xmm') and source.type == lift.X86_OP_MEM:
            return [f'r.{insn.reg_name(destination.reg)} = u128::from(m.read32({lift.address(insn, source.mem)}));']
        if destination.type == lift.X86_OP_MEM and source.type == lift.X86_OP_REG and insn.reg_name(source.reg).startswith('xmm'):
            return [f'm.write32({lift.address(insn, destination.mem)}, r.{insn.reg_name(source.reg)} as u32);']
    if insn.mnemonic == 'movq' and len(args) == 2:
        destination, source = args
        if destination.type == lift.X86_OP_REG and insn.reg_name(destination.reg).startswith('xmm'):
            value = (f'r.{insn.reg_name(source.reg)} as u64'
                     if source.type == lift.X86_OP_REG
                     else f'm.read64({lift.address(insn, source.mem)})')
            return [f'r.{insn.reg_name(destination.reg)} = u128::from({value});']
        if destination.type == lift.X86_OP_MEM and source.type == lift.X86_OP_REG and insn.reg_name(source.reg).startswith('xmm'):
            return [f'm.write64({lift.address(insn, destination.mem)}, r.{insn.reg_name(source.reg)} as u64);']
    if insn.mnemonic == 'movaps' and len(args) == 2 and all(
            arg.type == lift.X86_OP_REG and insn.reg_name(arg.reg).startswith('xmm') for arg in args):
        return [f'r.{insn.reg_name(args[0].reg)} = r.{insn.reg_name(args[1].reg)};']
    if insn.mnemonic == 'movaps' and len(args) == 2:
        destination, source = args
        if destination.type == lift.X86_OP_REG and insn.reg_name(destination.reg).startswith('xmm') and source.type == lift.X86_OP_MEM:
            return [f'r.{insn.reg_name(destination.reg)} = m.read128({lift.address(insn, source.mem)});']
        if destination.type == lift.X86_OP_MEM and source.type == lift.X86_OP_REG and insn.reg_name(source.reg).startswith('xmm'):
            return [f'm.write128({lift.address(insn, destination.mem)}, r.{insn.reg_name(source.reg)});']
    if insn.mnemonic == 'xorps' and len(args) == 2 and args[0].type == lift.X86_OP_REG:
        destination = insn.reg_name(args[0].reg)
        if destination.startswith('xmm') and args[1].type == lift.X86_OP_REG and args[0].reg == args[1].reg:
            return [f'r.{destination} = 0;']
        if destination.startswith('xmm') and args[1].type == lift.X86_OP_MEM:
            return [f'r.{destination} ^= m.read128({lift.address(insn, args[1].mem)});']
    if insn.mnemonic == 'xorpd' and len(args) == 2 and all(
            arg.type == lift.X86_OP_REG and args[0].reg == args[1].reg for arg in args):
        destination = insn.reg_name(args[0].reg)
        if destination.startswith('xmm'):
            return [f'r.{destination} = 0;']
    if insn.mnemonic == 'cvtsi2sd' and len(args) == 2 and all(arg.type == lift.X86_OP_REG for arg in args):
        destination = insn.reg_name(args[0].reg)
        source = insn.reg_name(args[1].reg)
        if destination.startswith('xmm'):
            return [f'let value = f64::from(r.{source} as i32).to_bits();',
                    f'r.{destination} = (r.{destination} & (!0u128 << 64)) | u128::from(value);']
    if insn.mnemonic == 'mulsd' and len(args) == 2 and args[0].type == lift.X86_OP_REG and args[1].type == lift.X86_OP_MEM:
        destination = insn.reg_name(args[0].reg)
        if destination.startswith('xmm'):
            source = lift.address(insn, args[1].mem)
            return [f'let lhs = f64::from_bits(r.{destination} as u64);',
                    f'let rhs = f64::from_bits(m.read64({source}));',
                    'let result = (lhs * rhs).to_bits();',
                    f'r.{destination} = (r.{destination} & (!0u128 << 64)) | u128::from(result);']
    if insn.mnemonic == 'cvtpd2ps' and len(args) == 2 and all(arg.type == lift.X86_OP_REG for arg in args):
        destination, source = (insn.reg_name(arg.reg) for arg in args)
        if destination.startswith('xmm') and source.startswith('xmm'):
            return [f'let source = r.{source};',
                    'let low = (f64::from_bits(source as u64) as f32).to_bits();',
                    'let high = (f64::from_bits((source >> 64) as u64) as f32).to_bits();',
                    f'r.{destination} = u128::from(low) | (u128::from(high) << 32);']
    if insn.mnemonic == 'movlpd' and len(args) == 2 and args[0].type == lift.X86_OP_MEM and args[1].type == lift.X86_OP_REG:
        source = insn.reg_name(args[1].reg)
        if source.startswith('xmm'):
            return [f'm.write64({lift.address(insn, args[0].mem)}, r.{source} as u64);']
    if insn.mnemonic in ('addss', 'subss', 'divss', 'mulss') and len(args) == 2 and args[0].type == lift.X86_OP_REG:
        destination = insn.reg_name(args[0].reg)
        if destination.startswith('xmm'):
            source = (f'r.{insn.reg_name(args[1].reg)} as u32'
                      if args[1].type == lift.X86_OP_REG
                      else f'm.read32({lift.address(insn, args[1].mem)})')
            operator = {'addss': '+', 'subss': '-', 'divss': '/', 'mulss': '*'}[insn.mnemonic]
            return [f'let lhs = f32::from_bits(r.{destination} as u32);',
                    f'let rhs = f32::from_bits({source});',
                    f'let result = (lhs {operator} rhs).to_bits();',
                    f'r.{destination} = (r.{destination} & (!0u128 << 32)) | u128::from(result);']
    if insn.mnemonic == 'unpcklps' and len(args) == 2 and all(
            arg.type == lift.X86_OP_REG and insn.reg_name(arg.reg).startswith('xmm') for arg in args):
        destination, source = (insn.reg_name(arg.reg) for arg in args)
        return [f'let destination = r.{destination};', f'let source = r.{source};',
                f'r.{destination} = (destination & 0xffffffff) | ((source & 0xffffffff) << 32)'
                ' | (((destination >> 32) & 0xffffffff) << 64)'
                ' | (((source >> 32) & 0xffffffff) << 96);']
    if insn.mnemonic == 'shufps' and len(args) == 3 and all(
            arg.type == lift.X86_OP_REG and insn.reg_name(arg.reg).startswith('xmm') for arg in args[:2]):
        destination, source = (insn.reg_name(arg.reg) for arg in args[:2])
        control = args[2].imm
        lanes = [(control >> shift) & 3 for shift in (0, 2, 4, 6)]
        return [f'let destination = r.{destination};', f'let source = r.{source};',
                f'r.{destination} = ((destination >> {lanes[0] * 32}) & 0xffffffff)'
                f' | (((destination >> {lanes[1] * 32}) & 0xffffffff) << 32)'
                f' | (((source >> {lanes[2] * 32}) & 0xffffffff) << 64)'
                f' | (((source >> {lanes[3] * 32}) & 0xffffffff) << 96);']
    if insn.mnemonic in ('addps', 'divps', 'mulps', 'subps') and len(args) == 2 and args[0].type == lift.X86_OP_REG:
        destination = insn.reg_name(args[0].reg)
        if destination.startswith('xmm'):
            source = (f'r.{insn.reg_name(args[1].reg)}'
                      if args[1].type == lift.X86_OP_REG
                      else f'm.read128({lift.address(insn, args[1].mem)})')
            operator = {'addps': '+', 'divps': '/', 'mulps': '*', 'subps': '-'}[insn.mnemonic]
            return [f'let destination = r.{destination};', f'let source = {source};',
                'let mut result = 0u128;',
                'for lane in 0..4 {',
                '    let shift = lane * 32;',
                '    let lhs = f32::from_bits((destination >> shift) as u32);',
                '    let rhs = f32::from_bits((source >> shift) as u32);',
                f'    result |= u128::from((lhs {operator} rhs).to_bits()) << shift;',
                '}', f'r.{destination} = result;']
    if insn.mnemonic == 'andps' and len(args) == 2 and args[0].type == lift.X86_OP_REG:
        destination = insn.reg_name(args[0].reg)
        if destination.startswith('xmm'):
            source = (f'r.{insn.reg_name(args[1].reg)}'
                      if args[1].type == lift.X86_OP_REG
                      else f'm.read128({lift.address(insn, args[1].mem)})')
            return [f'r.{destination} &= {source};']
    if insn.mnemonic == 'sqrtss' and len(args) == 2 and all(
            arg.type == lift.X86_OP_REG and insn.reg_name(arg.reg).startswith('xmm') for arg in args):
        destination, source = (insn.reg_name(arg.reg) for arg in args)
        return [f'let result = f32::from_bits(r.{source} as u32).sqrt().to_bits();',
                f'r.{destination} = (r.{destination} & (!0u128 << 32)) | u128::from(result);']
    if insn.mnemonic == 'cld':
        return ['r.direction = false;']
    if insn.mnemonic == 'std':
        return ['r.direction = true;']
    if insn.mnemonic == 'rep movsd':
        return ['let count = r.ecx;',
                'for _ in 0..count {',
                '    let value = m.read32(r.esi);',
                '    m.write32(r.edi, value);',
                '    if r.direction {',
                '        r.esi = r.esi.wrapping_sub(4);',
                '        r.edi = r.edi.wrapping_sub(4);',
                '    } else {',
                '        r.esi = r.esi.wrapping_add(4);',
                '        r.edi = r.edi.wrapping_add(4);',
                '    }',
                '}', 'r.ecx = 0;']
    if insn.mnemonic == 'stosd':
        return ['m.write32(r.edi, r.eax);',
                'if r.direction {',
                '    r.edi = r.edi.wrapping_sub(4);',
                '} else {',
                '    r.edi = r.edi.wrapping_add(4);',
                '}']
    if insn.mnemonic == 'cvtsd2ss' and insn.op_str == 'xmm0, xmm0':
        return ['let value = f64::from_bits(r.xmm0 as u64) as f32;',
                'r.xmm0 = (r.xmm0 & (!0u128 << 32)) | u128::from(value.to_bits());']
    if insn.mnemonic == 'comiss' and len(args) == 2:
        destination = insn.reg_name(args[0].reg)
        if not destination.startswith('xmm'):
            raise ValueError(f'unsupported COMISS destination at {insn.address:#x}')
        lhs = f'r.{destination}'
        rhs = (f'r.{insn.reg_name(args[1].reg)} as u32'
               if args[1].type == lift.X86_OP_REG
               else f'm.read32({lift.address(insn, args[1].mem)})')
        return [f'let lhs = f32::from_bits({lhs} as u32);',
                f'let rhs = f32::from_bits({rhs} as u32);',
                'let unordered = lhs.is_nan() || rhs.is_nan();',
                'r.carry = unordered || lhs < rhs;',
                'r.zero = unordered || lhs == rhs;',
                'r.parity = unordered;', 'r.overflow = false;', 'r.sign = false;']
    if insn.mnemonic == 'div' and len(args) == 1 and args[0].size == 4:
        return [f'let divisor = u64::from({lift.value(insn, args[0])});',
                'let dividend = (u64::from(r.edx) << 32) | u64::from(r.eax);',
                f'let quotient = dividend.checked_div(divisor).ok_or("x86 divide by zero at {insn.address:#x}")?;',
                f'if quotient > u32::MAX as u64 {{ return Err("x86 divide overflow at {insn.address:#x}".into()); }}',
                'r.eax = quotient as u32;', 'r.edx = (dividend % divisor) as u32;']
    if insn.mnemonic == 'imul' and len(args) == 2 and args[0].size == 4:
        lhs, rhs = (lift.value(insn, arg) for arg in args)
        return [f'let product = i64::from({lhs} as i32) * i64::from({rhs} as i32);',
                'let result = product as u32;',
                'r.overflow = product != i64::from(result as i32);', 'r.carry = r.overflow;',
                lift.store(insn, args[0], 'result')]
    if insn.mnemonic == 'imul' and len(args) == 3 and args[0].size == 4:
        lhs, rhs = (lift.value(insn, arg) for arg in args[1:])
        return [f'let product = i64::from({lhs} as i32) * i64::from({rhs} as i32);',
                'let result = product as u32;',
                'r.overflow = product != i64::from(result as i32);', 'r.carry = r.overflow;',
                lift.store(insn, args[0], 'result')]
    if insn.mnemonic == 'imul' and len(args) == 1 and args[0].size == 4:
        operand = lift.value(insn, args[0])
        return [f'let product = i64::from(r.eax as i32) * i64::from({operand} as i32);',
                'let bits = product as u64;', 'r.eax = bits as u32;',
                'r.edx = (bits >> 32) as u32;',
                'r.overflow = product != i64::from(r.eax as i32);', 'r.carry = r.overflow;']
    return lift.translate(insn)

def scan_function_scope(image, root, byte_limit=AUTO_FUNCTION_BYTE_LIMIT,
                         traversable_calls=(), stop_addresses=(),
                         returning_call_sites=(), returning_targets=(),
                         indirect_targets=None, function_end=None):
    """Return reachable instruction addresses and direct external boundaries."""
    base, sections = lift.pe_sections(image)
    if indirect_targets is None:
        indirect_targets = INDIRECT_TARGETS
    decoder = lift.Cs(lift.CS_ARCH_X86, lift.CS_MODE_32)
    decoder.detail = True
    pending, addresses, calls = [root], set(), set()
    scope_end = root + byte_limit
    while pending:
        pc = pending.pop()
        if pc in addresses or pc in stop_addresses:
            continue
        if pc < root or pc >= scope_end:
            raise ValueError(f'automatic function scope escaped {root:#x} at {pc:#x}')
        section = next((s for s in sections if s[0] <= pc-base < s[0]+s[1]), None)
        if section is None:
            raise ValueError(f'automatic function scope reached unmapped address {pc:#x}')
        rva, size, offset = section
        file_offset = offset + pc-base-rva
        body = image[file_offset:file_offset+min(15, rva+size-(pc-base))]
        insn = next(decoder.disasm(body, pc, count=1), None)
        if insn is None:
            raise ValueError(f'incomplete instruction in automatic function {root:#x} at {pc:#x}')
        addresses.add(pc)
        op, args = insn.mnemonic, insn.operands
        following = pc + insn.size
        if op == 'ret':
            continue
        if op in ('call', 'jmp') or op in lift.CONDITIONS:
            arg = args[0]
            if arg.type != lift.X86_OP_IMM:
                if op in ('call', 'jmp') and pc in INDIRECT_IMPORTS:
                    if op == 'call':
                        pending.append(following)
                    continue
                if op == 'call' and pc in indirect_targets:
                    targets = set(indirect_targets[pc])
                    unresolved = targets - set(traversable_calls)
                    calls.update(unresolved)
                    if not unresolved:
                        pending.append(following)
                    continue
                raise ValueError(f'unresolved {op} in automatic function {root:#x} at {pc:#x}: {insn.op_str}')
            target = arg.imm
            if op == 'call':
                local_call = function_end is not None and root <= target < function_end
                if local_call:
                    pending.extend((target, following))
                elif target in traversable_calls or target in returning_targets:
                    pending.append(following)
                if not local_call and target not in traversable_calls:
                    calls.add(target)
                    if pc in returning_call_sites and target not in returning_targets:
                        pending.append(following)
            elif op == 'jmp' and target in traversable_calls:
                pass
            elif root <= target < root + byte_limit:
                pending.append(target)
                if op != 'jmp':
                    pending.append(following)
            else:
                if target not in traversable_calls:
                    calls.add(target)
                if op != 'jmp':
                    pending.append(following)
        else:
            translate(insn)
            pending.append(following)
    return addresses, calls

def discover(image, entry, ranges, stops, imports, limit=None, indirect_targets=None,
             auto_function_roots=(), returning_targets=(), function_ends=None, report=None):
    if limit is None:
        limit = STARTUP_DISCOVERY_INSTRUCTION_LIMIT
    base, sections = lift.pe_sections(image)
    if indirect_targets is None:
        indirect_targets = INDIRECT_TARGETS
    if function_ends is None:
        function_ends = {}
    decoder = lift.Cs(lift.CS_ARCH_X86, lift.CS_MODE_32)
    decoder.detail = True
    resolved_calls = (set(imports) | set(stops) | set(XMM_BOUNDARIES)
                      | set(U64_DIV_BOUNDARIES) | set(X87_I64_BOUNDARIES))
    original_stops = stops
    # A caller advances past an automatic child only when that child's complete
    # reachable body has no unresolved direct-call frontier.
    incomplete = set(auto_function_roots)
    failed_auto = {}
    scan_count = 0
    dependency_passes = 0
    while True:
        dependency_passes += 1
        completed = set()
        for root in incomplete:
            function_stops = set(stops)
            if root in AUTO_FUNCTION_ENDS:
                function_stops.add(AUTO_FUNCTION_ENDS[root])
            try:
                _, boundaries = scan_function_scope(
                    image, root, traversable_calls=resolved_calls,
                    stop_addresses=function_stops,
                    returning_call_sites=VERIFIED_RETURNING_CALL_SITES,
                    returning_targets=returning_targets,
                    indirect_targets=indirect_targets,
                    function_end=function_ends.get(root))
            except ValueError as error:
                failed_auto[root] = str(error)
                continue
            scan_count += 1
            if not boundaries:
                completed.add(root)
        new = completed - resolved_calls
        if not new:
            break
        resolved_calls.update(new)
        incomplete.difference_update(new)
        incomplete.difference_update(failed_auto)
    auto_addresses, auto_boundaries = set(), set()
    for root in auto_function_roots:
        if root in failed_auto:
            continue
        function_stops = set(stops)
        if root in AUTO_FUNCTION_ENDS:
            function_stops.add(AUTO_FUNCTION_ENDS[root])
        try:
            addresses, boundaries = scan_function_scope(
                image, root, traversable_calls=resolved_calls,
                stop_addresses=function_stops,
                returning_call_sites=VERIFIED_RETURNING_CALL_SITES,
                returning_targets=returning_targets,
                indirect_targets=indirect_targets,
                function_end=function_ends.get(root))
        except ValueError as error:
            failed_auto[root] = str(error)
            continue
        scan_count += 1
        auto_addresses.update(addresses)
        auto_boundaries.update(boundaries)
    auto_boundaries.update(failed_auto)
    auto_boundaries.difference_update(auto_addresses)
    # An automatic caller's unresolved dependency must not remove code already
    # admitted by the explicit startup scope. Preserve failed scans and stops.
    auto_boundaries = {target for target in auto_boundaries
                       if target in failed_auto or not any(lo <= target < hi for lo, hi in ranges)}
    stops = set(stops) | auto_boundaries
    pending, decoded, occupied = [entry], {}, {}
    while pending:
        pc = pending.pop()
        if pc in stops or pc in decoded:
            continue
        if len(decoded) >= limit:
            raise ValueError(f'discovery budget exceeded at {pc:#x}')
        end = next((hi for lo, hi in ranges if lo <= pc < hi), None)
        if end is None and pc in auto_addresses:
            end = pc + 15
        if end is None:
            raise ValueError(f'unresolved control-flow target {pc:#x} outside startup scope')
        section = next((s for s in sections if s[0] <= pc-base < s[0]+s[1]), None)
        if section is None:
            raise ValueError(f'unmapped instruction at {pc:#x}')
        rva, size, offset = section
        offset += pc-base-rva
        body = image[offset:offset+min(15, end-pc, rva+size-(pc-base))]
        insn = next(decoder.disasm(body, pc, count=1), None)
        if insn is None:
            raise ValueError(f'incomplete instruction at {pc:#x}')
        for byte in range(pc, pc+insn.size):
            if byte in occupied:
                raise ValueError(f'overlapping instruction at {pc:#x} with {occupied[byte]:#x}')
            occupied[byte] = pc
        decoded[pc] = insn
        op, args = insn.mnemonic, insn.operands
        following = pc + insn.size
        if op == 'ret':
            continue
        if op in ('call', 'jmp') or op in lift.CONDITIONS:
            arg = args[0]
            blocked_auto_call = False
            if arg.type == lift.X86_OP_IMM:
                if not ((op in ('call', 'jmp') and arg.imm in imports)
                        or (op == 'call' and (arg.imm in XMM_BOUNDARIES
                                             or arg.imm in U64_DIV_BOUNDARIES
                                             or arg.imm in X87_I64_BOUNDARIES))):
                    pending.append(arg.imm)
            elif (op == 'call' and arg.type == lift.X86_OP_MEM
                  and not arg.mem.base and not arg.mem.index
                  and not arg.mem.segment and arg.mem.disp in imports):
                pass
            elif op in ('call', 'jmp') and arg.type == lift.X86_OP_REG and pc in INDIRECT_IMPORTS:
                pass
            elif op == 'call' and pc in indirect_targets:
                pending.extend(target for target in indirect_targets[pc] if target not in imports)
            else:
                raise ValueError(f'unresolved {op} at {pc:#x}: {insn.op_str}')
            if op == 'call' and pc in auto_addresses and following not in auto_addresses:
                blocked_auto_call = True
            if op != 'jmp' and not blocked_auto_call:
                pending.append(following)
        else:
            translate(insn)  # Reject unsupported instructions before writing output.
            pending.append(following)
    lift.validate_signed_branches(decoded.values())
    export = os.environ.get('OLDFRAME_EXPORT_DISCOVERY')
    original_report = report
    if export and report is None:
        report = {}
    if report is not None:
        report.update({
            'discovered_instructions': len(decoded),
            'translated_instructions': len(decoded),
            'execution_verified_instructions': None,
            'automatic_function_roots': len(auto_function_roots),
            'completed_automatic_functions': len(set(auto_function_roots) & resolved_calls),
            'automatic_scope_scans': scan_count,
            'automatic_dependency_passes': dependency_passes,
            'naive_scope_scans': len(auto_function_roots) * (dependency_passes + 1),
            'avoided_scope_scans': len(auto_function_roots) * (dependency_passes + 1) - scan_count,
            'unresolved_direct_targets': [f'{address:#010x}' for address in sorted(auto_boundaries)],
            'automatic_scan_errors': [
                {'root': f'{root:#010x}', 'error': failed_auto[root]}
                for root in sorted(failed_auto)
            ],
            'explicit_stop_addresses': [f'{address:#010x}' for address in sorted(set(stops) - auto_boundaries)],
        })
    if export:
        directory = Path(export)
        directory.mkdir(parents=True, exist_ok=True)
        label = 'production' if original_report is not None else 'fixture'
        config = {
            'executable_sha256': hashlib.sha256(image).hexdigest(),
            'entry': entry, 'ranges': ranges, 'stops': sorted(original_stops),
            'imports': sorted(imports), 'limit': limit,
            'byte_limit': AUTO_FUNCTION_BYTE_LIMIT,
            'indirect_targets': indirect_targets, 'indirect_imports': sorted(INDIRECT_IMPORTS),
            'auto_function_roots': auto_function_roots,
            'returning_targets': sorted(returning_targets),
            'function_ends': function_ends, 'automatic_ends': AUTO_FUNCTION_ENDS,
            'returning_call_sites': sorted(VERIFIED_RETURNING_CALL_SITES),
            'special_boundaries': sorted(XMM_BOUNDARIES | U64_DIV_BOUNDARIES | X87_I64_BOUNDARIES),
        }
        fields = ('discovered_instructions', 'translated_instructions',
                  'execution_verified_instructions', 'automatic_function_roots',
                  'completed_automatic_functions', 'automatic_scope_scans',
                  'automatic_dependency_passes', 'naive_scope_scans', 'avoided_scope_scans',
                  'unresolved_direct_targets', 'automatic_scan_errors', 'explicit_stop_addresses')
        reference = {'addresses': sorted(decoded), 'report': {key: report[key] for key in fields}}
        for suffix, data in [('config', config), ('reference', reference)]:
            (directory / f'{label}-{suffix}.json').write_text(
                json.dumps(data, indent=2) + '\n', encoding='utf-8')
    return decoded

def fixture_startup_code(image, indirect_targets, auto_roots):
    """Discover the deterministic checkpoint scope separately from production."""
    return discover(image, ENTRY, RANGES, startup_stops(image), IMPORTS | FIXTURE_IMPORTS,
                    indirect_targets=indirect_targets,
                    auto_function_roots=tuple(root for root in auto_roots
                                              if root not in PRODUCTION_ONLY_ROOTS))

@lru_cache(maxsize=1)
def prepare_native_startup_tools():
    root = Path(__file__).resolve().parent
    manifest = root / 'tools/native-cli/Cargo.toml'
    target = root / 'target/native-cli'
    try:
        subprocess.run(['cargo', 'build', '--release', '--offline', '--locked',
                        '--manifest-path', manifest, '--target-dir', target,
                        '--bin', 'oldframe-worklist', '--bin', 'oldframe-startup-index'],
                       cwd=root, check=True, stdout=subprocess.DEVNULL)
    except subprocess.CalledProcessError as error:
        raise ValueError(f'native startup tool build failed with {error.returncode}') from error
    return root, target

def run_native_startup(command, root):
    try:
        subprocess.run(command, cwd=root, check=True, stdout=subprocess.DEVNULL)
    except subprocess.CalledProcessError as error:
        raise ValueError(f'native startup tool failed with {error.returncode}') from error

def native_dependency_worklist(executable_path, index_path, cache_path, seeds, excluded, limit):
    """Use the native planner while the surrounding generator remains in Python."""
    root, target = prepare_native_startup_tools()
    output = ((Path(cache_path).with_suffix('.plan.json')) if cache_path
              else root / 'target/startup-worklist.json')
    command = [target / 'release/oldframe-worklist.exe', Path(executable_path).parent,
               '--analysis-index', index_path, '--output', output]
    for seed in seeds:
        command.extend(('--seed', hex(seed)))
    for address in sorted(excluded):
        command.extend(('--exclude', hex(address)))
    if limit:
        command.extend(('--limit', str(limit)))
    if cache_path:
        command.extend(('--cache', cache_path))
    run_native_startup(command, root)
    return json.loads(output.read_text(encoding='utf-8'))

def native_startup_metadata(executable_path, index_path):
    root, target = prepare_native_startup_tools()
    output = root / 'target/startup-index.json'
    run_native_startup([target / 'release/oldframe-startup-index.exe',
                        Path(executable_path).parent, '--analysis-index', index_path,
                        '--output', output], root)
    return json.loads(output.read_text(encoding='utf-8'))

def native_unsupported_ranking(executable_path, index_path, failures):
    root, directory = prepare_native_startup_tools()
    target = directory / 'release/oldframe-startup-index.exe'
    inputs = root / 'target/startup-scan-failures.json'
    output = root / 'target/startup-unsupported-ranking.json'
    write = json.dumps(failures, separators=(',', ':')) + '\n'
    if not inputs.exists() or inputs.read_text(encoding='utf-8') != write:
        inputs.write_text(write, encoding='utf-8', newline='\n')
    run_native_startup([target, Path(executable_path).parent, '--analysis-index', index_path,
                        '--rank-failures', inputs, '--output', output], root)
    return json.loads(output.read_text(encoding='utf-8'))

def fixture_dispatch_lines():
    imports = IMPORTS | FIXTURE_IMPORTS
    lines = []
    for target in sorted(set(PRODUCTION_ONLY_ROOTS) & set(imports)):
        argc = imports[target][1]
        cleanup = 1 if target in CDECL_IMPORTS else argc + 1
        lines.append(f'if !m.production && pc == {target:#x} {{ r.eax = m.import(pc, r.esp + 4, r.ecx)?; pc = m.read32(r.esp); r.esp += {cleanup * 4}; continue; }}')
    return lines

def export_startup_scan_reference(executable_path, output):
    """Export the existing scan inputs and independent reference results for Rust parity."""
    image = Path(executable_path).read_bytes()
    config = {
        'executable_sha256': hashlib.sha256(image).hexdigest(),
        'byte_limit': AUTO_FUNCTION_BYTE_LIMIT,
        'constructor_table': CONSTRUCTOR_TABLE,
        'ranges': RANGES,
        'assertion_roots': AUTO_ASSERTION_FUNCTIONS,
        'factory_batches': [
            {'root': root, 'end': AUTO_FACTORY_BATCH_ENDS.get(root),
             'registrars': AUTO_FACTORY_REGISTRARS.get(root, (0x420D40,))}
            for root in AUTO_FACTORY_BATCH_ROOTS
        ],
    }
    reference = {
        'constructor_targets': constructor_targets(image, RANGES),
        'assertion_stops': sorted(automatic_untaken_assertion_stops(image)),
        'factory_roots': automatic_factory_roots(image),
    }
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'config.json').write_text(json.dumps(config, indent=2) + '\n', encoding='utf-8')
    (output / 'reference.json').write_text(json.dumps(reference, indent=2) + '\n', encoding='utf-8')


def generate_startup(image, report=None, analysis_index_path=None, analysis_expand=0,
                     analysis_cache_path=None, executable_path=None):
    if hashlib.sha256(image).hexdigest() != DIGEST:
        raise ValueError('startup requires the verified U5.1 executable SHA-256')
    pe = unpack_from('<I', image, 60)[0]
    base, _ = lift.pe_sections(image)
    if base + unpack_from('<I', image, pe+40)[0] != ENTRY:
        raise ValueError('unexpected PE entry point')
    indirect_targets = startup_indirect_targets(image, RANGES)
    auto_roots = automatic_function_roots(image)
    returning_targets = set()
    function_ends = {}
    if analysis_index_path:
        if not executable_path:
            raise ValueError('indexed startup generation requires the executable path')
        metadata = native_startup_metadata(executable_path, analysis_index_path)
        returning_targets = set(metadata['returning_functions'])
        function_ends = dict(metadata['function_ends'])
        seeds = list(PRODUCTION_ONLY_ROOTS)
        excluded = (set(IMPORTS) | set(startup_stops(image))) - set(seeds)
        plan = native_dependency_worklist(executable_path, analysis_index_path,
                                          analysis_cache_path, seeds, excluded,
                                          analysis_expand or None)
        work, cycles, missing = plan['work'], plan['cycles'], plan['missing']
        cache_hit = plan.get('cache_hit', False)
        sites = metadata['indirect_sites']
        for address, targets in sites:
            indirect_targets.setdefault(address, tuple(targets))
        if analysis_expand:
            auto_roots = tuple(dict.fromkeys((*auto_roots, *work)))
        if report is not None:
            report['analysis_index'] = {
                'worklist_functions': len(work),
                'dependency_cycles': [[f'{address:#010x}' for address in part]
                                      for part in cycles],
                'missing_index_targets': [f'{address:#010x}' for address in missing],
                'admitted_index_functions': min(len(work), analysis_expand),
                'dependency_cache_hit': cache_hit,
                'returning_functions': len(returning_targets),
            }
    production_stops = set(startup_stops(image))
    for root in PRODUCTION_ONLY_ROOTS:
        end = function_ends.get(root)
        if end is not None:
            production_stops.difference_update(range(root, end))
    production_imports = set(IMPORTS) - set(PRODUCTION_ONLY_ROOTS)
    code = discover(image, ENTRY, RANGES, production_stops, production_imports,
                    indirect_targets=indirect_targets,
                    auto_function_roots=auto_roots, returning_targets=returning_targets,
                    function_ends=function_ends, report=report)
    fixture_code = fixture_startup_code(image, indirect_targets, auto_roots)
    if report is not None:
        report['production_discovered_instructions'] = len(code)
        report['fixture_discovered_instructions'] = len(fixture_code)
    code.update(fixture_code)
    if report is not None:
        report['discovered_instructions'] = report['translated_instructions'] = len(code)
    if analysis_index_path and report is not None:
        failures = report.get('automatic_scan_errors', ())
        ranking = native_unsupported_ranking(executable_path, analysis_index_path, failures)
        report['analysis_index']['unsupported_ranking'] = ranking
    emission = os.environ.get('OLDFRAME_EXPORT_EMISSION')
    if emission:
        config = {
            'executable_sha256': hashlib.sha256(image).hexdigest(),
            'addresses': sorted(code), 'entry': ENTRY,
            'budget': TRANSLATED_STARTUP_EXECUTION_BUDGET,
            'imports': {address: contract[1] for address, contract in IMPORTS.items()},
            'fixture_imports': {address: contract[1] for address, contract in FIXTURE_IMPORTS.items()},
            'cdecl': sorted(CDECL_IMPORTS), 'production_roots': sorted(PRODUCTION_ONLY_ROOTS),
            'indirect_targets': indirect_targets, 'indirect_imports': INDIRECT_IMPORTS,
            'indirect_expected': INDIRECT_IMPORT_TARGETS,
            'indirect_variants': {pc: list(variants.items()) for pc, variants in INDIRECT_IMPORT_VARIANTS.items()},
            'u64_div': sorted(U64_DIV_BOUNDARIES), 'x87_i64': sorted(X87_I64_BOUNDARIES),
        }
        path = Path(emission)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(config, indent=2) + '\n', encoding='utf-8')
    used = {'esp'}
    for insn in code.values():
        reads, writes = insn.regs_access()
        used.update(insn.reg_name(reg) for reg in (*reads, *writes))
    used.update(lift.LOW_WORD.get(
        reg, lift.LOW_BYTE.get(reg, lift.HIGH_BYTE.get(reg, reg))) for reg in list(used))
    buckets = {}
    for pc, insn in sorted(code.items()):
        buckets.setdefault(pc >> 14, []).append((pc, insn))
    module_names = {bucket: f'chunk_{bucket:06x}' for bucket in buckets}
    lines = ['// Generated locally by lift.py; do not edit.',
             'use super::Memory;', 'use crate::guest::CpuState as Registers;']
    lines += [f'#[path = "startup_lifted/{name}.rs"] mod {name};' for name in module_names.values()]
    lines += [
             '// Bounded startup x87 model: only the verified ST0/ST1 operations are admitted;',
             '// discovery must reject any instruction requiring a deeper or fuller x87 stack.',
             'enum Dispatch { Miss, Continue, Complete }',
             f'pub(super) fn run(m: &mut Memory, stop: u32) -> Result<(), String> {{ run_from(m, {ENTRY:#x}, stop) }}',
             'pub(super) fn run_from(m: &mut Memory, start: u32, stop: u32) -> Result<(), String> {',
             'let mut r = Registers { esp: 0x20000, ..Default::default() };',
             'let mut pc = start;',
             f'for _ in 0..{TRANSLATED_STARTUP_EXECUTION_BUDGET} {{',
             'if pc == 0x401140 && m.dirty_baseline.as_ref().is_some_and(Vec::is_empty) { m.dirty_baseline = Some(m.bytes.clone()); }',
             'if pc == stop { m.stack = r.esp; m.frame = r.ebp; m.eax = r.eax; m.ecx = r.ecx; m.esi = r.esi; return Ok(()); }',
             'let dispatch = match pc >> 14 {']
    lines[-1:-1] = fixture_dispatch_lines()
    lines += [f'{bucket:#x} => {name}::execute(&mut r, m, &mut pc, stop),' for bucket, name in module_names.items()]
    lines += ['_ => Ok(Dispatch::Miss),', ' }?;',
              'match dispatch {',
              'Dispatch::Continue => {},',
              'Dispatch::Complete => { m.stack = r.esp; m.frame = r.ebp; m.eax = r.eax; m.ecx = r.ecx; m.esi = r.esi; return Ok(()); },',
              'Dispatch::Miss => return Err(format!("unresolved startup address {pc:#x}")),',
              '}',
              '} Err(format!("startup execution budget exceeded at {pc:#x}"))', '}']
    chunks_dir = Path(__file__).with_name('src').joinpath('startup_lifted')
    chunks_dir.mkdir(exist_ok=True)
    expected_chunks = {f'{name}.rs' for name in module_names.values()}
    for stale in chunks_dir.glob('chunk_*.rs'):
        if stale.name not in expected_chunks:
            stale.unlink()
    for bucket, instructions in buckets.items():
        body = ['// Generated locally by lift.py; do not edit.',
                'use super::{Dispatch, Memory, Registers};',
                '#[allow(unused_variables)]',
                'pub(super) fn execute(r: &mut Registers, m: &mut Memory, next_pc: &mut u32, stop: u32) -> Result<Dispatch, String> {',
                'let mut pc = *next_pc;', 'match pc {']
        for pc, insn in instructions:
            body.append(f'{pc:#x} => {{ // {insn.mnemonic} {insn.op_str}')
            op, args, following = insn.mnemonic, insn.operands, pc+insn.size
            if op == 'call':
                if args[0].type == lift.X86_OP_IMM:
                    target = args[0].imm
                    if target == 0xF187A1:
                        body += ['let input = f64::from_bits(r.xmm0 as u64);',
                                 'let output = input.sin().to_bits();',
                                 'r.xmm0 = (r.xmm0 & (!0u128 << 64)) | u128::from(output);',
                                 f'pc = {following:#x};']
                    elif target in U64_DIV_BOUNDARIES:
                        body += ['let dividend = m.read64(r.esp);',
                                 'let divisor = m.read64(r.esp + 8);',
                                 f'if divisor == 0 {{ return Err("x86 divide by zero at {pc:#x}".into()); }}',
                                 'let quotient = dividend / divisor;',
                                 'r.eax = quotient as u32;', 'r.edx = (quotient >> 32) as u32;',
                                 'r.esp += 16;', f'pc = {following:#x};']
                    elif target in X87_I64_BOUNDARIES:
                        body += [f'if !r.x87_st0.is_finite() || r.x87_st0 < i64::MIN as f64 || r.x87_st0 >= (i64::MAX as f64 + 1.0) {{ return Err("unsupported _ftol2 input at {pc:#x}".into()); }}',
                                 'let value = r.x87_st0.trunc() as i64 as u64;',
                                 'r.eax = value as u32;', 'r.edx = (value >> 32) as u32;',
                                 'r.x87_st0 = r.x87_st1;', 'r.x87_st1 = 0.0;',
                                 f'pc = {following:#x};']
                    elif target in IMPORTS and target not in PRODUCTION_ONLY_ROOTS:
                        argc = IMPORTS[target][1]
                        cleanup = 1 if target in CDECL_IMPORTS else argc + 1
                        body += ['r.esp -= 4;', f'm.write32(r.esp, {following:#x});',
                                 f'r.eax = m.import({target:#x}, r.esp + 4, r.ecx)?;',
                                 f'r.esp += {cleanup*4};', f'pc = {following:#x};']
                    else:
                        body += ['r.esp -= 4;', f'm.write32(r.esp, {following:#x});', f'pc = {target:#x};']
                elif (args[0].type == lift.X86_OP_MEM and not args[0].mem.base
                      and not args[0].mem.index and not args[0].mem.segment
                      and args[0].mem.disp in IMPORTS):
                    # A decoded absolute IAT operand is stronger than an indexed target hint.
                    slot = args[0].mem.disp
                    argc = IMPORTS[slot][1]
                    cleanup = 1 if slot in CDECL_IMPORTS else argc + 1
                    body += ['r.esp -= 4;', f'm.write32(r.esp, {following:#x});',
                             f'r.eax = m.import({slot:#x}, r.esp + 4, r.ecx)?;',
                             f'r.esp += {cleanup*4};', f'pc = {following:#x};']
                elif pc in indirect_targets:
                    body += [f'let target = {lift.value(insn, args[0])};', 'r.esp -= 4;',
                             f'm.write32(r.esp, {following:#x});', 'match target {']
                    for target in indirect_targets[pc]:
                        if target in IMPORTS and target not in PRODUCTION_ONLY_ROOTS:
                            argc = IMPORTS[target][1]
                            cleanup = 1 if target in CDECL_IMPORTS else argc + 1
                            body.append(f'{target:#x} => {{ r.eax = m.import(target, r.esp + 4, r.ecx)?; r.esp += {cleanup*4}; pc = {following:#x}; }},')
                        else:
                            body.append(f'{target:#x} => {{ pc = target; }},')
                    body += ['_ if target == stop => return Ok(Dispatch::Complete),',
                             f'_ => return Err(format!("unresolved indirect call at {pc:#x}: target {{target:#x}}")),', '}']
                else:
                    slot = args[0].mem.disp if args[0].type == lift.X86_OP_MEM else INDIRECT_IMPORTS[pc]
                    variants = INDIRECT_IMPORT_VARIANTS.get(pc) if args[0].type == lift.X86_OP_REG else None
                    if variants:
                        target_expr = lift.value(insn, args[0])
                        body += [f'let target = {target_expr};', 'r.esp -= 4;',
                                 f'm.write32(r.esp, {following:#x});', 'match target {']
                        for expected, variant_slot in variants.items():
                            argc = IMPORTS[variant_slot][1]
                            cleanup = 1 if variant_slot in CDECL_IMPORTS else argc + 1
                            body.append(f'{expected:#x} => {{ r.eax = m.import({variant_slot:#x}, r.esp + 4, r.ecx)?; r.esp += {cleanup*4}; pc = {following:#x}; }},')
                        body += [f'_ => return Err(format!("unresolved indirect call at {pc:#x}: target {{target:#x}}")),', '}']
                    else:
                        argc = IMPORTS[slot][1]
                        if args[0].type == lift.X86_OP_REG:
                            expected = INDIRECT_IMPORT_TARGETS.get(pc, slot)
                            body.append(f'if {lift.value(insn, args[0])} != {expected:#x} {{ return Err(format!("unresolved indirect call at {pc:#x}")); }}')
                        body += ['r.esp -= 4;', f'm.write32(r.esp, {following:#x});',
                                 f'r.eax = m.import({slot:#x}, r.esp + 4, r.ecx)?;',
                                 f'r.esp += {(argc+1)*4};', f'pc = {following:#x};']
            elif op == 'ret':
                cleanup = args[0].imm if args else 0
                body += ['pc = m.read32(r.esp);', f'r.esp += {4+cleanup};']
            elif op == 'jmp':
                if args[0].type == lift.X86_OP_IMM:
                    target = args[0].imm
                else:
                    target = INDIRECT_IMPORTS[pc]
                    expected = INDIRECT_IMPORT_TARGETS.get(pc, target)
                    body.append(f'if {lift.value(insn, args[0])} != {expected:#x} {{ return Err(format!("unresolved indirect jump at {pc:#x}")); }}')
                if target in IMPORTS and target not in PRODUCTION_ONLY_ROOTS:
                    body += tail_import_lines(target)
                else:
                    body += [f'pc = {target:#x};']
            elif op in lift.CONDITIONS:
                body += [f'pc = if {lift.CONDITIONS[op]} {{ {args[0].imm:#x} }} else {{ {following:#x} }};']
            else:
                body += translate(insn) + [f'pc = {following:#x};']
            body.append('},')
        body += ['_ => return Ok(Dispatch::Miss),', '}', '*next_pc = pc;',
                 'Ok(Dispatch::Continue)', '}']
        path = chunks_dir / f'{module_names[bucket]}.rs'
        content = '\n'.join(body) + '\n'
        if not path.exists() or path.read_text(encoding='utf-8') != content:
            path.write_text(content, encoding='utf-8', newline='\n')
    header_size = unpack_from('<I', image, pe+24+60)[0]
    lines.append('pub(super) const PE_HEADERS: &[u8] = &[' + ','.join(str(b) for b in image[:header_size]) + '];')
    lines.append('pub(super) const IMPORT_SLOTS: &[u32] = &['
                 + ','.join(f'{slot:#x}' for slot in sorted(IMPORTS)) + '];')
    # Map initialized data as data, without embedding executable x86 sections.
    section_count = unpack_from('<H', image, pe+6)[0]
    section_table = pe+24+unpack_from('<H', image, pe+20)[0]
    data = bytearray()
    lines.append('pub(super) const IMAGE_DATA: &[u8] = include_bytes!("startup_data.bin");')
    lines.append('pub(super) const DATA_RANGES: &[(u32, usize, usize)] = &[')
    for index in range(section_count):
        record = section_table+40*index
        rva, size, offset = unpack_from('<III', image, record+12)
        flags = unpack_from('<I', image, record+36)[0]
        if flags & 0x20000000 or not size:
            continue
        lines.append(f'({base+rva:#x}, {len(data)}, {size}),')
        data.extend(image[offset:offset+size])
    lines.append('];')
    data_path = Path(__file__).with_name('src').joinpath('startup_data.bin')
    if not data_path.exists() or data_path.read_bytes() != data:
        data_path.write_bytes(data)
    print(f'Startup: {len(code)} reachable instructions, PE {ENTRY:#x} -> file table {FILE_TABLE_READY:#x}')
    return '\n'.join(lines)+'\n'
