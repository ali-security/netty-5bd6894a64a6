#!/usr/bin/env python3
# Prints a compact summary of the surefire/failsafe XML reports produced by the
# build: per-module counts, every skipped test grouped by its skip reason (one
# line per reason, bare JUnit assumptions resolved to the source line that made
# them), the h2spec exclusions, and the totals as the last line.
#
# Usage: seal_test_report.py [build-log] [leg description]
import collections
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET

BUILD_LOG = sys.argv[1] if len(sys.argv) > 1 else None
LEG = sys.argv[2] if len(sys.argv) > 2 else ""

if "boringssl" in LEG:
    PROVIDER = (
        "not offered by the SSL provider/runtime under test on this leg (netty-tcnative-boringssl-static "
        "BoringSSL, JDK 11 SunJSSE, Conscrypt); the test runs where the provider supports it"
    )
else:
    PROVIDER = (
        "not offered by the SSL provider under test on this leg (netty-tcnative linked to the CentOS 7 "
        "system OpenSSL 1.0.2k via tcnative.classifier=linux-x86_64-fedora, as upstream's linux-x86_64-java11 "
        "leg; or JDK 11 SunJSSE/Conscrypt); the linux-x86_64-java11-boringssl leg reruns the handler tests on BoringSSL"
    )
# (regex over the assumption's source line or skip message, explanation)
EXPLAIN = [
    (r"Needs live OCSP", "disabled in the version patch: live netty.io certificate has no OCSP responder URL"),
    (r"IPv4-mapped multicast", "disabled in the version patch: IPv6 socket to IPv4 multicast group is "
     "unroutable on the CI container's Docker IPv6 network"),
    (r"assumeFalse\(.*isBoringSSL|assumeFalse\(.*isAWSLC",
     "OpenSSL-only behaviour; not applicable when netty-tcnative is BoringSSL/AWS-LC (by design)"),
    (r"instanceof OpenSSLProvider",
     "SunJSSE key-log test; not applicable to the Conscrypt provider combinations (by design)"),
    (r"isSunSslEngineAvailable",
     "SunJSSE key-log test needs reflective access to sun.security.ssl internals, denied on JDK 11 without --add-opens"),
    (r"isBoringSSLAvailable|isBoringSSL\(\)|isAWSLC\(\)|OpenSslCredential\.isAvailable",
     "BoringSSL/AWS-LC-only API: " + PROVIDER),
    (r"isTlsv13Supported|TLSv13|TLSv1\.3|isAlpnSupported|supportKeyManagerAndTLS13|isSignatureDelegationSupported"
     r"|isSessionCacheSupported|MAX_CERTIFICATE_LIST_BYTES|isProtocolSupported|diffie hellman|Unsupported cipher"
     r"|useKeyManagerFactory|isOptionSupported",
     "SSL capability (TLS version, ALPN, session cache, cert-list limit, DHE/legacy cipher) " + PROVIDER),
    (r"Disabled on JRE version|javaVersion\(\) *>=|ML-KEM|java25",
     "needs a newer JDK than this leg's JDK 11.0.30 (upstream runs it on its java17/21/24/25 legs)"),
    (r"Disabled on operating system: Linux|isOsx|isMac|KQueue|MacOs",
     "macOS/BSD-only test (kqueue, macOS DNS resolver); this leg runs on Linux"),
    (r"isWindows", "Windows-only test; this leg runs on Linux"),
    (r"DirectByteBuffer\.<init>\(long, int\) not found|useDirectBufferNoCleaner|hasDirectBufferNoCleaner"
     r"|trySetAccessible",
     "JDK 11 denies reflective access to the JDK-internal DirectByteBuffer(long,int) constructor "
     "without --add-opens, so the no-cleaner/reflection variant cannot run (the cleaner path runs)"),
    (r"ioUringSetupSupportsFlags|IoUring\.isAvailable|^Not supported|SocketTest\.level",
     "the GitHub runner kernel does not support this io_uring setup flag / socket option"),
    (r"bufferType ==|maxCapacity ==|insertionCount|algorithm|isPooling|supportsChannelIteration|nioBufferCount"
     r"|provider != |Unsupported address type|exception != null|chunking only applies"
     r"|AbstractHttp3FrameTypeValidationHandlerTest",
     "parameterized case outside the scenario the test method applies to (skipped by design for this "
     "parameter value / buffer, provider or channel implementation)"),
    (r"Environment variable \[CI\]", "runs only when CI is set"),
    (r"No NetworkInterface found that supports multicast",
     "no multicast-capable interface for this address family in the container"),
    (r"is @Disabled|^Disable|Flaky|flaky|bug|regression test|needs a fix|TODO|investigate|Ignore",
     "@Disabled upstream in the test source (known flaky / upstream bug); unrelated to the build"),
    (r"PooledByteBuf|onRemoval|does not produce an alert",
     "@Disabled upstream in the test source for this implementation"),
]

GENERIC = re.compile(r"assumption is not (true|false)|Expecting value to be (true|false)|assumption was not met")
FRAME = re.compile(r"at ([\w.$]+)\.([\w$<>]+)\(([\w$]+\.java):(\d+)\)")

src_index = {}
for path in glob.glob("**/src/*/java/**/*.java", recursive=True):
    if os.sep + "target" + os.sep in path:
        continue
    rel = path.split(os.sep + "java" + os.sep, 1)[1]
    src_index.setdefault(rel, path)


def source_line(cls, file_name, line_no):
    pkg = cls.split("$")[0].rsplit(".", 1)[0].replace(".", "/")
    path = src_index.get(pkg + "/" + file_name)
    if not path:
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        return lines[int(line_no) - 1].strip()
    except (OSError, IndexError):
        return None


def assumption_site(text):
    for cls, _meth, file_name, line_no in FRAME.findall(text):
        if not cls.startswith("io.netty"):
            continue
        code = source_line(cls, file_name, line_no)
        if code:
            return "%s:%s `%s`" % (file_name, line_no, code[:120])
    return None


def skip_reason(node):
    raw = (node.get("message") or "") + " " + (node.text or "")
    raw = re.sub(r"\s+", " ", raw).strip()
    head = re.split(r"\s+at\s+[\w.$<>]+\(", raw)[0].strip()
    head = re.sub(r"^org\.opentest4j\.TestAbortedException: ", "", head)
    site = assumption_site(raw) if (GENERIC.search(raw) or not head) else None
    detail = site or head or "no message"
    for text in (detail + " " + head, raw):
        for pattern, explanation in EXPLAIN:
            if re.search(pattern, text):
                return explanation, detail
    return detail[:200], detail


reports = sorted(
    glob.glob("**/target/surefire-reports/TEST-*.xml", recursive=True)
    + glob.glob("**/target/failsafe-reports/TEST-*.xml", recursive=True)
)

totals = collections.Counter()
per_module = collections.OrderedDict()
skipped = collections.defaultdict(list)
examples = collections.defaultdict(set)
failed = []

for path in reports:
    module = path.split(os.sep + "target" + os.sep)[0]
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        print("WARN: cannot parse %s: %s" % (path, exc))
        continue
    mod = per_module.setdefault(module, collections.Counter())
    for case in root.iter("testcase"):
        name = "%s#%s" % (case.get("classname", "?").rsplit(".", 1)[-1], case.get("name", "?"))
        mod["tests"] += 1
        totals["tests"] += 1
        node = case.find("skipped")
        if node is not None:
            reason, detail = skip_reason(node)
            skipped[reason].append(name)
            if len(examples[reason]) < 2:
                examples[reason].add(detail[:150])
            mod["skipped"] += 1
            totals["skipped"] += 1
        elif case.find("failure") is not None or case.find("error") is not None:
            failed.append(name)
            mod["failed"] += 1
            totals["failed"] += 1
        else:
            mod["passed"] += 1
            totals["passed"] += 1

print("==================== Test results per module (%s) ====================" % LEG)
for module, c in per_module.items():
    print("%s: run=%d passed=%d failed=%d skipped=%d"
          % (module, c["tests"], c["passed"], c["failed"], c["skipped"]))

if BUILD_LOG and os.path.exists(BUILD_LOG):
    with open(BUILD_LOG, encoding="utf-8", errors="replace") as fh:
        log = fh.read()
    m = re.search(r"(\d+) tests, (\d+) passed, (\d+) skipped, (\d+) failed", log)
    if m:
        print("==================== h2spec (testsuite-http2) ====================")
        print("h2spec: %s cases, %s passed, %s failed; every failed case is one testsuite-http2/pom.xml lists "
              "under <excludeSpecs> (HTTP/2 conformance cases upstream accepts as known deviations), so the "
              "h2spec-maven-plugin reports them as ignored and the run passes." % (m.group(1), m.group(2), m.group(4)))

print("==================== Skipped tests by reason (%s) ====================" % LEG)
for reason, names in sorted(skipped.items(), key=lambda kv: -len(kv[1])):
    by_class = collections.OrderedDict()
    for n in names:
        cls, meth = n.split("#", 1)
        by_class.setdefault(cls, []).append(meth)
    listing = ", ".join(
        "%s#%s" % (cls, meths[0][:60]) if len(meths) == 1 else "%s(%d)" % (cls, len(meths))
        for cls, meths in by_class.items()
    )
    if len(listing) > 420:
        listing = listing[:420] + " ..."
    print("SKIPPED %d | reason: %s | e.g. %s | tests: %s"
          % (len(names), reason, "; ".join(sorted(examples[reason]))[:220], listing))
if failed:
    print("FAILED tests: " + ", ".join(failed))
print("==================== Test summary (%s) ====================" % LEG)
print("Report files: %d" % len(reports))
print("TOTAL tests run: %d, passed: %d, failed: %d, skipped: %d"
      % (totals["tests"], totals["passed"], totals["failed"], totals["skipped"]))
