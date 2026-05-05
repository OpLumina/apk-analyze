#!/usr/bin/env bash
# apkanalyze.sh — APK pull + static vulnerability scan
# WSL only: every device call goes through adb.exe, never plain adb
#
# Dependencies:
#   jadx       (optional, best decompile)  https://github.com/skylot/jadx
#   apktool    (optional, manifest decode) https://apktool.org
#   grep, find, unzip  (standard)
#   parallel   (optional, highly recommended for speed) https://www.gnu.org/software/parallel/

set -euo pipefail

# ── Config ─────────────────────────────────────────────────────────────────────
ADB_EXE="adb.exe"
SERIAL=""
# Max parallel jobs. 0 = auto (nproc). Resolved to a concrete positive integer
# early so it is safe to pass directly to jadx --threads-count and GNU parallel.
MAX_JOBS=0

# ── Resolve thread count ───────────────────────────────────────────────────────
# Called once after argument parsing so -J <N> is respected.
# Sets JOBS to a positive integer; never leaves it at 0.
resolve_jobs() {
    if [[ "${MAX_JOBS:-0}" -gt 0 ]]; then
        JOBS="$MAX_JOBS"
    else
        JOBS=$(nproc 2>/dev/null || echo 4)
        # nproc can return 0 on some container setups — guard against it
        if [[ "$JOBS" -lt 1 ]]; then JOBS=4; fi
    fi
}

# ── Colours ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[0;33m'
CYAN='\033[0;36m'; GREEN='\033[0;32m'; RESET='\033[0m'

# ── adb.exe wrapper ─────────────────────────────────────────────────────────────
run_adb_exe() {
    if [[ -n "$SERIAL" ]]; then
        "$ADB_EXE" -s "$SERIAL" "$@"
    else
        "$ADB_EXE" "$@"
    fi
}

# ── Helpers ────────────────────────────────────────────────────────────────────
mandatory_disclaimer() {
    echo -e "${RED}╔════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${RED}║                        LEGAL DISCLAIMER                        ║${RESET}"
    echo -e "${RED}╠════════════════════════════════════════════════════════════════╣${RESET}"
    echo -e "${RED}║ Unauthorized scanning, decompiling, or analysis of             ║${RESET}"
    echo -e "${RED}║ applications you do not own or have explicit permission to     ║${RESET}"
    echo -e "${RED}║ test is illegal and unethical.                                 ║${RESET}"
    echo -e "${RED}║                                                                ║${RESET}"
    echo -e "${RED}║ By continuing, you agree that you have legal authorization.    ║${RESET}"
    echo -e "${RED}╚════════════════════════════════════════════════════════════════╝${RESET}"
    echo -ne "\n${YELLOW}Type 'ACK' to acknowledge and proceed: ${RESET}"
    read -r user_ack < /dev/tty
    if [[ "$user_ack" != "ACK" ]]; then
        echo -e "${RED}[!] Acknowledgment failed. Exiting.${RESET}"
        exit 1
    fi
    echo -e "${GREEN}[+] Acknowledged. Proceeding...${RESET}\n"
}

check_adb_exe() {
    if ! run_adb_exe version &>/dev/null; then
        echo -e "${RED}[!] adb.exe not found or not responding.${RESET}"
        echo    "    Add platform-tools to your PATH, e.g.:"
        echo    "    export PATH=\$PATH:/mnt/c/Users/<you>/AppData/Local/Android/Sdk/platform-tools"
        exit 1
    fi
}

# ── jadx preflight ─────────────────────────────────────────────────────────────
# Sets JADX_BIN to the working binary, or returns 1 if jadx is unusable.
# Distinguishes between "not on PATH" and "on PATH but broken" so the caller
# can emit a more useful message in each case.
find_jadx() {
    local bin=""
    command -v jadx     &>/dev/null && bin="jadx"
    command -v jadx.bat &>/dev/null && bin="${bin:-jadx.bat}"
    [[ -z "$bin" ]] && return 1          # not found at all

    # Verify it actually starts — catches bad Java version, corrupt install, etc.
    if ! "$bin" --version &>/dev/null; then
        echo -e "${YELLOW}[!] jadx found at '$(command -v "$bin")' but failed to start.${RESET}"
        echo -e "${YELLOW}    Check your Java version (jadx requires JRE 11+):${RESET}"
        echo -e "${YELLOW}      java -version${RESET}"
        return 1
    fi

    local ver
    ver=$("$bin" --version 2>&1 | head -1)
    echo -e "  ${GREEN}jadx OK: $ver${RESET}"
    JADX_BIN="$bin"
    return 0
}

# Returns 0 if a jadx output directory looks like a valid decompile
# (contains at least one .java or .kt file).  An empty or marker-only
# directory left by a previously broken run is treated as stale.
jadx_cache_valid() {
    local dir="$1"
    [[ -d "$dir" ]] || return 1
    local count
    count=$(find "$dir" -type f \( -name "*.java" -o -name "*.kt" \) 2>/dev/null | head -1)
    [[ -n "$count" ]]
}

list_devices()       { echo -e "\n${CYAN}Connected devices:${RESET}";           run_adb_exe devices; }
list_packages()      { echo -e "\n${CYAN}Installed packages:${RESET}";          run_adb_exe shell pm list packages  | sed 's/package://' | sort; }
list_user_packages() { echo -e "\n${CYAN}User-installed packages:${RESET}";     run_adb_exe shell pm list packages -3 | sed 's/package://' | sort; }

get_apk_path() {
    local package="$1"
    run_adb_exe shell pm path "$package" \
        | sed 's/package://' | sed 's/\r//' \
        | grep 'base\.apk' | head -1 | awk '{$1=$1};1'
}

pull_apk() { run_adb_exe pull "$1" "$2"; }

# ── Vulnerability patterns ─────────────────────────────────────────────────────
# Format: SEVERITY|CATEGORY|LABEL|REGEX|EXCLUDE_REGEX (last field optional)
# EXCLUDE_REGEX: if non-empty, matches on this pattern suppress the finding
# (used to reduce false positives, e.g. skip comment-only lines)
declare -a PATTERNS=(
    # ── Crypto ──────────────────────────────────────────────────────────────
    # Skip lines that are purely comments (// ... or * ...)
    "HIGH|CRYPTO|Weak cipher DES/3DES|\b(DESede?|TripleDES)\s*[(\"]|getInstance\([\"'][^\"']*DES[^\"']*[\"']|Cipher\.getInstance\([^)]*\bDES\b|SecretKeyFactory\.getInstance\([^)]*DES|KeyGenerator\.getInstance\([^)]*DES|AlgorithmParameters\.getInstance\([^)]*DES|SecretKeySpec\([^,]+,\s*[\"']DES[\"']|^\\s*(//|\\*).*$"
    "HIGH|CRYPTO|ECB mode|getInstance\([\"'][^\"']*(ECB)[^\"']*[\"']|/ECB/PKCS|/ECB/No"
    "HIGH|CRYPTO|MD5 hash|MessageDigest\.getInstance\([\"']MD5[\"']|DigestUtils\.md5|\.md5\(|getMD5\(|md5Hash\(|Hashing\.md5\(\)"
    "HIGH|CRYPTO|SHA-1 hash|MessageDigest\.getInstance\([\"']SHA-?1[\"']|DigestUtils\.sha1|Hashing\.sha1\(\)"
    "HIGH|CRYPTO|Insecure Random|\bnew\s+java\.util\.Random\b|\bnew\s+Random\b(?!\s*\(seed)"
    "MEDIUM|CRYPTO|Static IV/key|private\s+(static\s+)?(final\s+)?byte\[\]\s+\w*(iv|IV|key|KEY|secret|SECRET)\s*=\s*\{|IV\s*=\s*new\s+byte\[\]\s*\{"
    "MEDIUM|CRYPTO|Padding oracle risk|PKCS5Padding|PKCS7Padding|NoPadding"

    # ── Secrets ─────────────────────────────────────────────────────────────
    # Tighter: require assignment context and minimum length; exclude obvious placeholders
    "CRITICAL|SECRETS|Hardcoded password|(password|passwd|pwd)\s*[:=]\s*[\"'][^\"'\\$\{\}]{6,}[\"']"
    "CRITICAL|SECRETS|Hardcoded API key|(api[_-]?key|apikey|api[_-]?secret|secret[_-]?key|auth[_-]?token|access[_-]?token)\s*[:=]\s*[\"'][^\"'\\$\{\}]{10,}[\"']"
    "CRITICAL|SECRETS|Firebase URL|https://[a-z0-9-]+\.firebaseio\.com"
    "CRITICAL|SECRETS|Firebase API key|AIza[0-9A-Za-z_-]{35}"
    "CRITICAL|SECRETS|AWS access key|AKIA[0-9A-Z]{16}"
    "CRITICAL|SECRETS|AWS secret key|aws[_-]secret[_-]access[_-]key\s*[:=]\s*[\"'][A-Za-z0-9/+=]{40}[\"']"
    "CRITICAL|SECRETS|GCP service account key|\"type\"\s*:\s*\"service_account\""
    "CRITICAL|SECRETS|Private key block|-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----|-----BEGIN OPENSSH PRIVATE KEY-----"
    "CRITICAL|SECRETS|Generic bearer token|[Bb]earer\s+[A-Za-z0-9\-_\.]{20,}"
    "CRITICAL|SECRETS|Hardcoded JWT|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    "HIGH|SECRETS|GitHub token|gh[pousr]_[A-Za-z0-9]{36,}"
    "HIGH|SECRETS|Slack token|xox[baprs]-[A-Za-z0-9-]{10,}"
    "HIGH|SECRETS|Google OAuth client secret|\"client_secret\"\s*:\s*\"[A-Za-z0-9_-]{24,}\""
    "HIGH|SECRETS|Stripe key|sk_(live|test)_[A-Za-z0-9]{24,}"

    # ── Network ─────────────────────────────────────────────────────────────
    # Broader allowlist for common non-sensitive schema/namespace URLs
    "HIGH|NETWORK|Cleartext HTTP|http://(?!schemas\.android\.com|schemas\.openxmlformats\.org|www\.w3\.org|www\.apache\.org|xml\.apache\.org|purl\.org|ns\.adobe\.com|ns\.microsoft\.com|127\.0\.0\.1|localhost|10\.|192\.168\.|[a-z]+\.example\.com)[a-zA-Z0-9._/%-]{5,}"
    "HIGH|NETWORK|SSL error suppression|onReceivedSslError\s*\([^)]+\)\s*\{[^}]*(?!super\.|handler\.cancel\(\))handler\.proceed"
    "HIGH|NETWORK|Allow-all hostname verifier|ALLOW_ALL_HOSTNAME_VERIFIER|allowAllHostnames\(\)|NullHostnameVerifier|AllowAllHostnameVerifier"
    "HIGH|NETWORK|Trust-all certificate manager|checkServerTrusted\s*\([^)]+\)\s*\{\s*\}|new\s+X509TrustManager\(\)|TrustAll|TRUST_ALL|setHostnameVerifier\s*\(\s*SSLSocketFactory\.ALLOW_ALL_HOSTNAME_VERIFIER"
    "MEDIUM|NETWORK|Certificate pinning disabled|setCertificateChainCleaner\s*\(\s*null\s*\)|noHostnameVerifier\(\)|hostnameVerifier\s*\{\s*_,\s*_\s*->\s*true\s*\}"
    "MEDIUM|NETWORK|Custom TrustManager|implements\s+X509TrustManager"
    "LOW|NETWORK|Plaintext traffic flag|android:usesCleartextTraffic\s*=\s*[\"']true[\"']"

    # ── Storage ─────────────────────────────────────────────────────────────
    "HIGH|STORAGE|World-readable/writable|MODE_WORLD_(READABLE|WRITABLE)"
    "MEDIUM|STORAGE|External storage write|getExternalStorageDirectory|getExternalFilesDir|Environment\.getExternalStorage"
    "MEDIUM|STORAGE|SQLite raw query|\.rawQuery\s*\(|\.execSQL\s*\("
    "MEDIUM|STORAGE|SharedPreferences plaintext|(getSharedPreferences|edit\(\)\.putString)\s*\("
    "LOW|STORAGE|Insecure temp file|File\.createTempFile\s*\(|createTempFile\s*\("

    # ── Components ───────────────────────────────────────────────────────────
    "HIGH|COMPONENTS|Exported activity no permission|<activity[^>]+android:exported\s*=\s*[\"']true[\"'][^>]*(?!android:permission)[^>]*>"
    "MEDIUM|COMPONENTS|Dynamic class loading|DexClassLoader|PathClassLoader|InMemoryDexClassLoader|BaseDexClassLoader|loadClass\s*\("
    "MEDIUM|COMPONENTS|JavaScript in WebView|setJavaScriptEnabled\s*\(\s*true\s*\)"
    "MEDIUM|COMPONENTS|WebView JS interface|addJavascriptInterface\s*\("
    "MEDIUM|COMPONENTS|Intent without package|new\s+Intent\s*\(\s*[\"'][^\"']+[\"']\s*\)|Intent\s*\(\s*(Intent\.[A-Z_]+)\s*\)(?!\s*\.setPackage)"
    "MEDIUM|COMPONENTS|Implicit broadcast|sendBroadcast\s*\([^,)]+\)(?!\s*,)"
    "LOW|COMPONENTS|Exported content provider|<provider[^>]+android:exported\s*=\s*[\"']true[\"']"

    # ── Injection ────────────────────────────────────────────────────────────
    "HIGH|INJECTION|SQL injection risk|rawQuery\s*\([^,]+\+[^,]+,|execSQL\s*\([^)]*\+"
    "HIGH|INJECTION|Command injection|Runtime\.getRuntime\(\)\.exec\s*\(\s*(?:new\s+String\[\]\s*\{)?\s*(?![\"']/bin/|[\"']/system/)[^)]*(?:\+|\$\{)"
    "MEDIUM|INJECTION|Path traversal|new\s+File\s*\([^)]*(?:getIntent|getExtra|request\.getParam|getQueryParam)[^)]*\)"

    # ── Logging ──────────────────────────────────────────────────────────────
    "MEDIUM|LOGGING|Sensitive data in log|Log\.[dviwe]\s*\([^,]+,\s*[^;]*(password|token|secret|key|auth|credential|ssn|credit|card)[^;]*\)|Timber\.(d|i|v|w)\s*\([^;]*(password|token|secret|key)[^;]*\)"
    "LOW|LOGGING|Debug log present|Log\.[dv]\s*\("
    "LOW|LOGGING|System.out.println|System\.out\.println\s*\("
    "LOW|LOGGING|printStackTrace|\.printStackTrace\s*\(\s*\)"

    # ── Misc ─────────────────────────────────────────────────────────────────
    "INFO|MISC|Runtime exec|Runtime\.getRuntime\(\)\.exec\s*\("
    "INFO|MISC|Reflection usage|java\.lang\.reflect\.(Method|Field|Constructor)|Class\.forName\s*\("
    "INFO|MISC|Native library load|System\.loadLibrary\s*\(|System\.load\s*\("
    "INFO|MISC|StrictMode disabled|StrictMode\.setThreadPolicy|StrictMode\.setVmPolicy"
    "INFO|MISC|Debug build flag|BuildConfig\.DEBUG|if\s*\(\s*BuildConfig\.DEBUG"
    "MEDIUM|MISC|Hardcoded IP address|\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b(?!\s*/[*\s])"
)

# ── File extensions to scan (used in find commands) ────────────────────────────
SCAN_EXTS=( "*.java" "*.kt" "*.smali" "*.xml" "*.json" "*.js" "*.gradle" "*.properties" "*.yaml" "*.yml" "*.conf" )

# Build the find -name expression from SCAN_EXTS
build_find_name_expr() {
    local args=()
    for ext in "${SCAN_EXTS[@]}"; do
        [[ ${#args[@]} -gt 0 ]] && args+=(-o)
        args+=(-name "$ext")
    done
    printf '%s\n' "${args[@]}"
}

# Directories to skip entirely (resource dirs, build artifacts, test fixtures)
SKIP_DIRS=(
    "*/res/anim" "*/res/animator" "*/res/drawable" "*/res/color"
    "*/res/font" "*/res/mipmap" "*/res/interpolator" "*/res/transition"
    "*/res/raw" "*/build/intermediates" "*/.gradle" "*/__MACOSX"
    "*/androidTest" "*/test/java" "*/test/kotlin"
)

# Build find -path prune expression
build_prune_expr() {
    local args=()
    for d in "${SKIP_DIRS[@]}"; do
        [[ ${#args[@]} -gt 0 ]] && args+=(-o)
        args+=(-path "$d" -prune)
    done
    printf '%s\n' "${args[@]}"
}

# ── Parallel-capable file scan ─────────────────────────────────────────────────
# Writes one TSV line per finding to a temp file for deduplication + sorting.
# Format: SEVERITY\tCATEGORY\tLABEL\tFILE\tLINENO\tSNIPPET

# scan_file_patterns: called per-file (exported for parallel)
# Usage: scan_file_patterns <file> <patterns_file> >> <results_tmp>
scan_file_patterns() {
    local file="$1"
    local patterns_file="$2"

    # FIX (bug #2): removed the dead `content=$(cat "$file")` variable that was
    # assigned but never used — grep already reads the file directly per pattern.

    while IFS='|' read -r severity category label pattern; do
        [[ -z "$pattern" ]] && continue
        grep -nPi "$pattern" "$file" 2>/dev/null | while IFS=: read -r lineno match; do
            # Skip obvious false positives: pure comment lines
            local stripped="${match#"${match%%[![:space:]]*}"}"  # ltrim
            case "$stripped" in
                //*|'*'*|'#'*) continue ;;
            esac
            # Truncate snippet
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
                "$severity" "$category" "$label" "$file" "$lineno" "${match:0:140}"
        done
    done < "$patterns_file"
}
export -f scan_file_patterns

# ── Native library analysis ────────────────────────────────────────────────────
check_native_libs() {
    local src_dir="$1"
    mapfile -t libs < <(find "$src_dir" -type f -name "*.so" 2>/dev/null)
    [[ ${#libs[@]} -eq 0 ]] && return

    echo -e "${CYAN}[*] Native libraries (.so) detected:${RESET}"
    for lib in "${libs[@]}"; do echo "    • $lib"; done
    echo ""

    local have_file=0 have_readelf=0 have_strings=0 have_nm=0
    command -v file     &>/dev/null && have_file=1
    command -v readelf  &>/dev/null && have_readelf=1
    command -v strings  &>/dev/null && have_strings=1
    command -v nm       &>/dev/null && have_nm=1

    local DANGEROUS_FUNS=( strcpy strcat sprintf vsprintf gets system popen execl execv execve memcpy memmove )

    for lib in "${libs[@]}"; do
        echo -e "${CYAN}── Analyzing: $(basename "$lib") ─────────────────────────────${RESET}"
        echo -e "    Path: $lib"

        # Verify ELF
        if [[ $have_file -eq 1 ]]; then
            if ! file "$lib" | grep -q "ELF"; then
                echo -e "  ${YELLOW}[!] Not a valid ELF binary — skipping${RESET}"
                continue
            fi
            local arch
            arch=$(file "$lib" | grep -oP '(ARM|AArch64|x86[_-]64|MIPS)' | head -1 || true)
            [[ -n "$arch" ]] && echo "    Architecture: $arch"
        fi

        # Security flags
        if [[ $have_readelf -eq 1 ]]; then
            local relro="NONE" nx="UNKNOWN" pie="NO" stripped="UNKNOWN" fortify="NO"

            readelf -l "$lib" 2>/dev/null | grep -q "GNU_RELRO" && relro="PARTIAL"
            readelf -d "$lib" 2>/dev/null | grep -q "BIND_NOW"  && relro="FULL"

            if readelf -W -l "$lib" 2>/dev/null | grep -q "GNU_STACK.*RWE"; then
                nx="DISABLED"
            else
                nx="ENABLED"
            fi

            readelf -h "$lib" 2>/dev/null | grep -q "DYN" && pie="YES"

            if readelf -s "$lib" 2>/dev/null | grep -q "FUNC"; then
                stripped="NO"
            else
                stripped="YES (no symbol table)"
            fi

            # FORTIFY_SOURCE: look for __*_chk symbols
            readelf -s "$lib" 2>/dev/null | grep -q "_chk@" && fortify="YES"

            local relro_color="$RED" nx_color="$GREEN" pie_color="$GREEN" fortify_color="$YELLOW"
            [[ "$relro" == "FULL" ]]    && relro_color="$GREEN"
            [[ "$relro" == "PARTIAL" ]] && relro_color="$YELLOW"
            [[ "$nx"    == "DISABLED" ]] && nx_color="$RED"
            [[ "$pie"   == "NO" ]]      && pie_color="$YELLOW"
            [[ "$fortify" == "YES" ]]   && fortify_color="$GREEN"

            echo -e "  ${GREEN}Binary hardening:${RESET}"
            echo -e "    RELRO:    ${relro_color}${relro}${RESET}"
            echo -e "    NX/DEP:   ${nx_color}${nx}${RESET}"
            echo -e "    PIE:      ${pie_color}${pie}${RESET}"
            echo -e "    FORTIFY:  ${fortify_color}${fortify}${RESET}"
            echo -e "    Stripped: $stripped"
        fi

        # Dangerous function imports (faster via nm or readelf -s than strings)
        if [[ $have_nm -eq 1 ]]; then
            echo -e "  ${YELLOW}Dangerous imported functions:${RESET}"
            local found_funs=()
            for fn in "${DANGEROUS_FUNS[@]}"; do
                if nm -D "$lib" 2>/dev/null | grep -q "\b${fn}\b"; then
                    found_funs+=("$fn")
                fi
            done
            if [[ ${#found_funs[@]} -gt 0 ]]; then
                for f in "${found_funs[@]}"; do echo "    ⚠  $f"; done
            else
                echo -e "    ${GREEN}None of the common dangerous functions found${RESET}"
            fi
        elif [[ $have_strings -eq 1 ]]; then
            echo -e "  ${YELLOW}Potentially dangerous functions (via strings):${RESET}"
            strings "$lib" 2>/dev/null \
                | grep -wE "$(IFS='|'; echo "${DANGEROUS_FUNS[*]}")" \
                | sort -u | sed 's/^/    • /' || true
        fi

        echo ""
    done
}

# ── Manifest analysis ──────────────────────────────────────────────────────────
is_binary_file() {
    local non_print
    non_print=$(head -c 512 "$1" 2>/dev/null | tr -d '[:print:][:space:]' | wc -c)
    [[ "$non_print" -gt 150 ]]
}

check_manifest() {
    local manifest="$1"
    echo -e "\n${CYAN}── Manifest Analysis ──────────────────────────────────────${RESET}"

    if [[ ! -f "$manifest" ]]; then
        echo -e "  ${YELLOW}(manifest not found — skipping)${RESET}"
        return
    fi

    if is_binary_file "$manifest"; then
        echo -e "  ${YELLOW}[!] AndroidManifest.xml is binary (raw APK format).${RESET}"
        echo -e "  ${YELLOW}    Install apktool for decoded manifest analysis.${RESET}"
        echo -e "  ${YELLOW}    Skipping manifest checks — continuing to static scan.${RESET}"
        return
    fi

    echo -e "  ${GREEN}Manifest is readable (decoded).${RESET}"

    # Dangerous flags
    local -a flags=(
        'android:debuggable="true"'
        'android:allowBackup="true"'
        'android:usesCleartextTraffic="true"'
        'android:testOnly="true"'
        'android:networkSecurityConfig'
    )
    for flag in "${flags[@]}"; do
        if grep -q "$flag" "$manifest" 2>/dev/null; then
            if [[ "$flag" == 'android:networkSecurityConfig' ]]; then
                echo -e "  ${GREEN}✓  networkSecurityConfig present${RESET}"
            else
                echo -e "  ${YELLOW}⚠  $flag${RESET}"
            fi
        elif [[ "$flag" == 'android:networkSecurityConfig' ]]; then
            echo -e "  ${YELLOW}⚠  No networkSecurityConfig — may allow cleartext by default${RESET}"
        fi
    done

    # Minimum SDK check (API < 21 = weak TLS defaults)
    local min_sdk
    min_sdk=$(grep -oP 'android:minSdkVersion\s*=\s*"\K[0-9]+' "$manifest" 2>/dev/null | head -1 || true)
    if [[ -n "$min_sdk" && "$min_sdk" -lt 21 ]]; then
        echo -e "  ${YELLOW}⚠  minSdkVersion=$min_sdk (< 21) — weak TLS defaults possible${RESET}"
    fi

    # Exported components
    local exported_count
    exported_count=$(grep -cE 'android:exported\s*=\s*"true"' "$manifest" 2>/dev/null || true)
    if [[ "$exported_count" -gt 0 ]]; then
        echo -e "  ${YELLOW}⚠  $exported_count exported component(s) found${RESET}"
    fi

    # Exported without permission
    local exported_no_perm
    exported_no_perm=$(grep -cP '<(activity|receiver|service|provider)[^>]+android:exported\s*=\s*"true"(?![^>]*android:permission)' "$manifest" 2>/dev/null || true)
    if [[ "$exported_no_perm" -gt 0 ]]; then
        echo -e "  ${RED}⚠  $exported_no_perm exported component(s) with no android:permission${RESET}"
    fi

    # Dangerous permissions
    local -a danger_perms=(
        READ_SMS SEND_SMS RECEIVE_SMS
        READ_CONTACTS WRITE_CONTACTS
        READ_CALL_LOG PROCESS_OUTGOING_CALLS
        CAMERA RECORD_AUDIO
        ACCESS_FINE_LOCATION ACCESS_COARSE_LOCATION BACKGROUND_LOCATION
        READ_EXTERNAL_STORAGE WRITE_EXTERNAL_STORAGE MANAGE_EXTERNAL_STORAGE
        SYSTEM_ALERT_WINDOW REQUEST_INSTALL_PACKAGES
        BIND_ACCESSIBILITY_SERVICE BIND_DEVICE_ADMIN
        CHANGE_NETWORK_STATE CHANGE_WIFI_STATE
        READ_PHONE_STATE READ_PHONE_NUMBERS
    )
    local found_perms=()
    for perm in "${danger_perms[@]}"; do
        grep -q "$perm" "$manifest" 2>/dev/null && found_perms+=("$perm")
    done
    if [[ ${#found_perms[@]} -gt 0 ]]; then
        echo -e "  ${YELLOW}Dangerous permissions:${RESET}"
        for p in "${found_perms[@]}"; do echo "    • $p"; done
    else
        echo -e "  ${GREEN}No dangerous permissions found.${RESET}"
    fi
}

# ── JSON escape helper ─────────────────────────────────────────────────────────
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//$'\t'/\\t}"
    s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"
    printf '%s' "$s"
}

# ── Static scan (parallel-aware) ───────────────────────────────────────────────
scan_dir() {
    local src_dir="$1"
    local out_json="${2:-}"
    # 1 = jadx decompiled successfully, 0 = scanning raw extracted APK only
    local jadx_ok="${3:-1}"

    echo -e "\n${CYAN}── Static Analysis ─────────────────────────────────────────${RESET}"

    # Write patterns to a temp file so subprocesses can read them
    local patterns_tmp
    patterns_tmp=$(mktemp /tmp/apk_patterns_XXXXXX)
    for entry in "${PATTERNS[@]}"; do
        IFS='|' read -r severity category label pattern <<< "$entry"
        printf '%s|%s|%s|%s\n' "$severity" "$category" "$label" "$pattern"
    done > "$patterns_tmp"

    # Collect files (single find, pruning skip dirs)
    local prune_args=()
    for d in "${SKIP_DIRS[@]}"; do
        prune_args+=(-path "$d" -prune -o)
    done

    local name_args=()
    # FIX (bug #3): renamed loop variable from `first` to `name_first` to avoid
    # shadowing the `json_first` variable used later in the JSON output block.
    local name_first=1
    for ext in "${SCAN_EXTS[@]}"; do
        if [[ $name_first -eq 0 ]]; then name_args+=(-o); fi
        name_args+=(-name "$ext")
        name_first=0
    done

    local files_tmp
    files_tmp=$(mktemp /tmp/apk_files_XXXXXX)
    find "$src_dir" \
        "${prune_args[@]}" \
        \( "${name_args[@]}" \) -print 2>/dev/null > "$files_tmp"

    local file_count
    file_count=$(wc -l < "$files_tmp")
    echo -e "  Scanning ${file_count} files ..."

    # ── Run scans (parallel if available, else sequential) ─────────────────
    local results_tmp
    results_tmp=$(mktemp /tmp/apk_results_XXXXXX)

    if command -v parallel &>/dev/null; then
        echo -e "  Using GNU parallel (${JOBS} jobs) ..."
        parallel --jobs "$JOBS" --will-cite \
            scan_file_patterns {} "$patterns_tmp" \
            :::: "$files_tmp" >> "$results_tmp" 2>/dev/null || true
    else
        echo -e "  (install GNU parallel for faster scans)"
        local scanned=0
        while IFS= read -r file; do
            (( scanned++ )) || true
            if (( scanned % 100 == 0 )); then
                printf "\r  Progress: %d / %d files" "$scanned" "$file_count"
            fi
            scan_file_patterns "$file" "$patterns_tmp" >> "$results_tmp" 2>/dev/null || true
        done < "$files_tmp"
        printf "\r%60s\r" ""
    fi

    rm -f "$patterns_tmp" "$files_tmp"

    # ── Deduplicate & sort findings ────────────────────────────────────────
    # Key: severity|label|file|snippet (collapse per-line duplicates)
    declare -A seen_keys
    declare -a findings=()
    declare -A cat_counts=( [CRITICAL]=0 [HIGH]=0 [MEDIUM]=0 [LOW]=0 [INFO]=0 )
    local total=0 crits=0

    while IFS=$'\t' read -r severity category label file lineno snippet; do
        local key="${severity}|${label}|${file}|${snippet:0:60}"
        [[ -n "${seen_keys[$key]:-}" ]] && continue
        seen_keys["$key"]=1
        (( total++ )) || true
        [[ "$severity" == "CRITICAL" || "$severity" == "HIGH" ]] && (( crits++ )) || true
        cat_counts["$severity"]=$(( ${cat_counts[$severity]:-0} + 1 ))
        findings+=("${severity}"$'\t'"${category}"$'\t'"${label}"$'\t'"${file}"$'\t'"${lineno}"$'\t'"${snippet}")
    done < <(sort "$results_tmp" 2>/dev/null)

    rm -f "$results_tmp"

    # ── Print results grouped by severity ──────────────────────────────────
    echo -e "\n${CYAN}── Findings ────────────────────────────────────────────────${RESET}"

    if [[ ${#findings[@]} -eq 0 ]]; then
        echo -e "  ${GREEN}No findings detected.${RESET}"
    else
        for sev in CRITICAL HIGH MEDIUM LOW INFO; do
            for entry in "${findings[@]}"; do
                IFS=$'\t' read -r s cat label file lineno snippet <<< "$entry"
                [[ "$s" != "$sev" ]] && continue
                case "$s" in
                    CRITICAL|HIGH)
                        printf "  ${RED}[%s]${RESET} %s\n      %s:%s\n      → %s\n\n" \
                            "$s" "$label" "$file" "$lineno" "$snippet" ;;
                    MEDIUM)
                        printf "  ${YELLOW}[%s]${RESET} %s\n      %s:%s\n      → %s\n\n" \
                            "$s" "$label" "$file" "$lineno" "$snippet" ;;
                    LOW)
                        printf "  ${CYAN}[%s]${RESET} %s\n      %s:%s\n      → %s\n\n" \
                            "$s" "$label" "$file" "$lineno" "$snippet" ;;
                    *)
                        printf "  [%s] %s\n      %s:%s\n      → %s\n\n" \
                            "$s" "$label" "$file" "$lineno" "$snippet" ;;
                esac
            done
        done
    fi

    # ── Summary ────────────────────────────────────────────────────────────
    echo "======================================================================"
    printf "  Files scanned : %d\n" "$file_count"
    for sev in CRITICAL HIGH MEDIUM LOW INFO; do
        printf "  %-10s: %d\n" "$sev" "${cat_counts[$sev]:-0}"
    done
    echo -e "  ──────────────────────────────────────────"
    echo -e "  Total: $total   Critical/High: ${RED}${crits}${RESET}"
    if [[ "$jadx_ok" -eq 0 ]]; then
        echo -e "  ${RED}⚠  Scanned raw APK resources only — results unreliable without jadx${RESET}"
    fi
    echo "======================================================================"

    # ── JSON output ────────────────────────────────────────────────────────
    if [[ -n "$out_json" ]]; then
        printf '{\n  "package": "%s",\n  "generated": "%s",\n  "files_scanned": %d,\n  "findings": [\n' \
            "$(json_escape "$PACKAGE")" "$(date -Iseconds)" "$file_count" > "$out_json"
        # FIX (bug #3): renamed from `first` to `json_first` — distinct from
        # `name_first` used in the find-args block above in the same function.
        local json_first=1
        for entry in "${findings[@]}"; do
            IFS=$'\t' read -r s cat label file lineno snippet <<< "$entry"
            [[ $json_first -eq 0 ]] && printf ',\n' >> "$out_json"
            json_first=0
            printf '    {\n      "severity": "%s",\n      "category": "%s",\n      "label": "%s",\n      "file": "%s",\n      "line": %s,\n      "snippet": "%s"\n    }' \
                "$(json_escape "$s")" "$(json_escape "$cat")" "$(json_escape "$label")" \
                "$(json_escape "$file")" "$lineno" "$(json_escape "$snippet")" >> "$out_json"
        done
        printf '\n  ],\n  "summary": {\n    "files_scanned": %d,\n    "total": %d,\n    "critical": %d,\n    "high": %d,\n    "medium": %d,\n    "low": %d,\n    "info": %d\n  }\n}\n' \
            "$file_count" "$total" \
            "${cat_counts[CRITICAL]:-0}" "${cat_counts[HIGH]:-0}" \
            "${cat_counts[MEDIUM]:-0}" "${cat_counts[LOW]:-0}" "${cat_counts[INFO]:-0}" >> "$out_json"
        echo -e "  ${GREEN}JSON saved → $out_json${RESET}"
    fi
}

# ── Usage ──────────────────────────────────────────────────────────────────────
usage() {
    cat <<EOF

${CYAN}apkanalyze.sh${RESET} — APK static vulnerability analyzer (WSL / adb.exe)

Usage:
  ./apkanalyze.sh [options]

Options:
  -p <package>     Pull and analyze a single package   (e.g. com.example.app)
  -a <file.apk>    Analyze a local APK file (no device needed)
  -l               List ALL installed packages via adb.exe
  --exinstall      List user-installed (non-system) packages
  -D               List connected devices via adb.exe
  -s <serial>      Target a specific device serial
  -o <folder>      Output folder for results (created if missing)
  -j <out.json>    Save findings as JSON inside output folder
  -J <N>           Parallel jobs (default: auto/nproc; requires GNU parallel)
  -k               Keep working directory after analysis (default: always kept)
  --help, -h       Show this help

Speed tips:
  Install GNU parallel:  sudo apt install parallel
  Install jadx:          https://github.com/skylot/jadx/releases
  Install apktool:       https://apktool.org

Examples:
  ./apkanalyze.sh -D
  ./apkanalyze.sh --exinstall
  ./apkanalyze.sh -p com.example.app -o ./results -j report.json
  ./apkanalyze.sh -a myapp.apk -o ./results -j report.json -J 8

EOF
    exit 0
}

# ── Argument parsing ───────────────────────────────────────────────────────────
PACKAGE=""
APK_LOCAL=""
DO_LIST=0
DO_DEVICES=0
DO_EXINSTALL=0
OUT_JSON=""
OUT_FOLDER=""
# FIX (bug #1): KEEP is parsed but the script never cleaned up temp dirs anyway,
# so the flag is retained as a no-op placeholder and documented honestly above.
KEEP=0

# FIX (bug #4): pre-pass loop now checks for mutual exclusivity between
# --exinstall and -p / -a, and safely handles an empty ARGS array.
ARGS=()
for arg in "$@"; do
    case "$arg" in
        --help)      usage ;;
        --exinstall) DO_EXINSTALL=1 ;;
        *)           ARGS+=("$arg") ;;
    esac
done

# FIX (bug #4): when ARGS is empty, pass no arguments rather than a single
# empty-string argument, which previously caused getopts to misparse.
if [[ ${#ARGS[@]} -gt 0 ]]; then
    set -- "${ARGS[@]}"
else
    set --
fi

while getopts "p:a:s:j:o:J:lDkh" opt; do
    case $opt in
        p) PACKAGE="$OPTARG" ;;
        a) APK_LOCAL="$OPTARG" ;;
        s) SERIAL="$OPTARG" ;;
        j) OUT_JSON="$OPTARG" ;;
        o) OUT_FOLDER="$OPTARG" ;;
        J) MAX_JOBS="$OPTARG" ;;
        l) DO_LIST=1 ;;
        D) DO_DEVICES=1 ;;
        k) KEEP=1 ;;
        h) usage ;;
        *) usage ;;
    esac
done

# Resolve thread count now that -J has been parsed
resolve_jobs

# FIX (bug #5): detect conflicting flags early and exit with a clear message
# rather than silently running --exinstall and ignoring -p / -a.
if [[ $DO_EXINSTALL -eq 1 && ( -n "$PACKAGE" || -n "$APK_LOCAL" ) ]]; then
    echo -e "${RED}[!] --exinstall cannot be combined with -p or -a.${RESET}"
    exit 1
fi

# Local APK doesn't need a device
if [[ -z "$APK_LOCAL" ]]; then
    # FIX (bug #6): check $# AFTER set -- so the count reflects the
    # post-processed ARGS array, not the raw "$@" before pre-pass stripping.
    if [[ $# -eq 0 && $DO_EXINSTALL -eq 0 ]]; then usage; fi
    # Only check adb when we actually need it
    if [[ $DO_DEVICES -eq 1 || $DO_LIST -eq 1 || -n "$PACKAGE" || $DO_EXINSTALL -eq 1 ]]; then
        check_adb_exe
    fi
fi

if [[ -n "$PACKAGE" || -n "$APK_LOCAL" ]]; then
    mandatory_disclaimer
fi

# Resolve output folder
if [[ -n "$OUT_FOLDER" ]]; then
    mkdir -p "$OUT_FOLDER"
    [[ -n "$OUT_JSON" ]] && OUT_JSON="$OUT_FOLDER/$(basename "$OUT_JSON")"
fi

# ── Device list ────────────────────────────────────────────────────────────────
[[ $DO_DEVICES -eq 1 ]] && { list_devices; exit 0; }
[[ $DO_LIST    -eq 1 ]] && { list_packages; exit 0; }

# ── --exinstall ────────────────────────────────────────────────────────────────
if [[ $DO_EXINSTALL -eq 1 ]]; then
    echo -e "${CYAN}[*] Fetching user-installed packages ...${RESET}"
    echo    "    Running: adb.exe shell pm list packages -3"
    mapfile -t USER_PKGS < <(
        run_adb_exe shell pm list packages -3 \
            | sed 's/package://' | sed 's/\r//' | awk 'NF' | sort
    )
    echo ""
    echo -e "${CYAN}User-installed (non-system) packages:${RESET}\n"
    pkg_current=0
    for pkg in "${USER_PKGS[@]}"; do
        [[ -z "$pkg" ]] && continue
        (( pkg_current++ )) || true
        echo "  [$pkg_current] $pkg"
    done
    echo -e "\n  Total: ${#USER_PKGS[@]} packages"
    echo -e "\n  To analyze one:  ./apkanalyze.sh -p <package>\n"
    exit 0
fi

# ── Single package ─────────────────────────────────────────────────────────────
if [[ -n "$PACKAGE" ]]; then
    WORK_DIR="${OUT_FOLDER:-./apkanalyze_${PACKAGE}}"
    mkdir -p "$WORK_DIR"
    echo -e "  ${GREEN}Working in: $WORK_DIR${RESET}"

    APK_FILE="$WORK_DIR/base.apk"

    if [[ -f "$APK_FILE" ]]; then
        echo -e "${YELLOW}[~] APK already exists, skipping pull: $APK_FILE${RESET}"
    else
        echo -e "${CYAN}[*] Resolving device path for $PACKAGE ...${RESET}"
        DEVICE_PATH=$(get_apk_path "$PACKAGE")
        [[ -z "$DEVICE_PATH" ]] && { echo -e "${RED}[!] Package not found on device.${RESET}"; exit 1; }
        echo "    Device path: $DEVICE_PATH"
        echo -e "${CYAN}[*] Pulling APK ...${RESET}"
        pull_apk "$DEVICE_PATH" "$APK_FILE"
        echo -e "  ${GREEN}APK saved: $APK_FILE${RESET}"
    fi

    [[ ! -s "$APK_FILE" ]] && { echo -e "${RED}[!] APK missing or empty.${RESET}"; exit 1; }
    echo -e "  ${GREEN}APK: $APK_FILE ($(du -sh "$APK_FILE" | cut -f1))${RESET}"

    EXTRACT_DIR="$WORK_DIR/extracted"
    if [[ -d "$EXTRACT_DIR" && -n "$(ls -A "$EXTRACT_DIR" 2>/dev/null)" ]]; then
        echo -e "${YELLOW}[~] Already extracted: $EXTRACT_DIR${RESET}"
    else
        echo -e "${CYAN}[*] Extracting APK ...${RESET}"
        mkdir -p "$EXTRACT_DIR"
        unzip -o "$APK_FILE" -d "$EXTRACT_DIR" 2>&1 | grep -v "inflating\|creating\|extracting" || true
        echo -e "  ${GREEN}Extracted to: $EXTRACT_DIR${RESET}"
    fi

    MANIFEST="$EXTRACT_DIR/AndroidManifest.xml"
    if command -v apktool &>/dev/null; then
        APKTOOL_OUT="$WORK_DIR/apktool_out"
        if [[ -f "$APKTOOL_OUT/AndroidManifest.xml" ]]; then
            echo -e "${YELLOW}[~] apktool output exists, skipping decode${RESET}"
            MANIFEST="$APKTOOL_OUT/AndroidManifest.xml"
        else
            echo -e "${CYAN}[*] Decoding manifest with apktool ...${RESET}"
            apktool d -f -o "$APKTOOL_OUT" "$APK_FILE" 2>&1 \
                | while IFS= read -r line; do printf "  apktool: %s\n" "$line"; done || true
            if [[ -f "$APKTOOL_OUT/AndroidManifest.xml" ]]; then
                MANIFEST="$APKTOOL_OUT/AndroidManifest.xml"
            fi
        fi
    fi
    check_manifest "$MANIFEST"

    SRC_DIR="$EXTRACT_DIR"
    JADX_OK=0
    JADX_BIN=""
    if find_jadx; then
        JADX_OUT="$WORK_DIR/jadx_src"
        if jadx_cache_valid "$JADX_OUT"; then
            echo -e "${YELLOW}[~] jadx output exists and looks valid, skipping decompile: $JADX_OUT${RESET}"
            SRC_DIR="$JADX_OUT"
            JADX_OK=1
        else
            # Stale or empty dir from a previously broken run — remove and retry
            if [[ -d "$JADX_OUT" ]]; then
                rm -rf "$JADX_OUT"
                echo -e "${YELLOW}[~] Removed stale jadx output dir, re-decompiling ...${RESET}"
            fi
            echo -e "${CYAN}[*] Decompiling with jadx (${JOBS} threads) ...${RESET}"
            "$JADX_BIN" --log-level ERROR --threads-count "$JOBS" \
                -d "$JADX_OUT" "$APK_FILE" 2>&1 \
                | while IFS= read -r line; do printf "  jadx: %s\n" "$line"; done || true
            if jadx_cache_valid "$JADX_OUT"; then
                SRC_DIR="$JADX_OUT"
                JADX_OK=1
                echo -e "  ${GREEN}jadx decompile complete → $JADX_OUT${RESET}"
            else
                echo -e "${YELLOW}[!] jadx produced no source files — scanning extracted resources only.${RESET}"
            fi
        fi
    else
        echo -e "${YELLOW}[!] jadx not available — scanning extracted resources only.${RESET}"
    fi

    # Warn clearly when scanning raw bytecode: patterns target Java/Kotlin source
    # and results will be empty or severely incomplete without decompiled code.
    if [[ $JADX_OK -eq 0 ]]; then
        echo -e ""
        echo -e "${RED}╔════════════════════════════════════════════════════════════════╗${RESET}"
        echo -e "${RED}║              ⚠  DECOMPILATION UNAVAILABLE                      ║${RESET}"
        echo -e "${RED}╠════════════════════════════════════════════════════════════════╣${RESET}"
        echo -e "${RED}║ jadx did not produce decompiled Java/Kotlin source.            ║${RESET}"
        echo -e "${RED}║ Patterns are designed for source code — scanning raw APK       ║${RESET}"
        echo -e "${RED}║ resources (XML, assets, configs) only. Findings will be        ║${RESET}"
        echo -e "${RED}║ severely limited and a clean result does NOT mean the app      ║${RESET}"
        echo -e "${RED}║ is safe. Install jadx for a meaningful scan:                   ║${RESET}"
        echo -e "${RED}║   https://github.com/skylot/jadx/releases                     ║${RESET}"
        echo -e "${RED}╚════════════════════════════════════════════════════════════════╝${RESET}"
        echo -e ""
    fi

    echo -e "${CYAN}[*] Checking for native libraries ...${RESET}"
    check_native_libs "$SRC_DIR"

    echo -e "${CYAN}[*] Scanning for vulnerability patterns in: $SRC_DIR ...${RESET}"
    scan_dir "$SRC_DIR" "$OUT_JSON" "$JADX_OK"
    exit 0
fi

# ── Local APK ──────────────────────────────────────────────────────────────────
if [[ -n "$APK_LOCAL" ]]; then
    PACKAGE=$(basename "$APK_LOCAL" .apk)
    WORK_DIR="${OUT_FOLDER:-./apkanalyze_${PACKAGE}}"
    mkdir -p "$WORK_DIR"
    echo -e "${CYAN}[*] Using local APK: $APK_LOCAL${RESET}"
    echo -e "  ${GREEN}Working in: $WORK_DIR${RESET}"

    EXTRACT_DIR="$WORK_DIR/extracted"
    mkdir -p "$EXTRACT_DIR"
    unzip -q "$APK_LOCAL" -d "$EXTRACT_DIR" 2>/dev/null || true

    MANIFEST="$EXTRACT_DIR/AndroidManifest.xml"
    if command -v apktool &>/dev/null; then
        apktool d -f -o "$WORK_DIR/apktool_out" "$APK_LOCAL" &>/dev/null || true
        if [[ -f "$WORK_DIR/apktool_out/AndroidManifest.xml" ]]; then
            MANIFEST="$WORK_DIR/apktool_out/AndroidManifest.xml"
        fi
    fi
    check_manifest "$MANIFEST"

    SRC_DIR="$EXTRACT_DIR"
    JADX_OK=0
    JADX_BIN=""
    if find_jadx; then
        JADX_OUT="$WORK_DIR/jadx_src"
        if jadx_cache_valid "$JADX_OUT"; then
            echo -e "${YELLOW}[~] jadx output exists and looks valid, skipping decompile: $JADX_OUT${RESET}"
            SRC_DIR="$JADX_OUT"
            JADX_OK=1
        else
            if [[ -d "$JADX_OUT" ]]; then
                rm -rf "$JADX_OUT"
                echo -e "${YELLOW}[~] Removed stale jadx output dir, re-decompiling ...${RESET}"
            fi
            echo -e "${CYAN}[*] Decompiling with jadx (${JOBS} threads) ...${RESET}"
            "$JADX_BIN" --log-level ERROR --threads-count "$JOBS" \
                -d "$JADX_OUT" "$APK_LOCAL" 2>&1 \
                | while IFS= read -r line; do printf "  jadx: %s\n" "$line"; done || true
            if jadx_cache_valid "$JADX_OUT"; then
                SRC_DIR="$JADX_OUT"
                JADX_OK=1
                echo -e "  ${GREEN}jadx decompile complete → $JADX_OUT${RESET}"
            else
                echo -e "${YELLOW}[!] jadx produced no source files — scanning extracted resources only.${RESET}"
            fi
        fi
    else
        echo -e "${YELLOW}[!] jadx not available — scanning extracted resources only.${RESET}"
    fi

    if [[ $JADX_OK -eq 0 ]]; then
        echo -e ""
        echo -e "${RED}╔════════════════════════════════════════════════════════════════╗${RESET}"
        echo -e "${RED}║              ⚠  DECOMPILATION UNAVAILABLE                      ║${RESET}"
        echo -e "${RED}╠════════════════════════════════════════════════════════════════╣${RESET}"
        echo -e "${RED}║ jadx did not produce decompiled Java/Kotlin source.            ║${RESET}"
        echo -e "${RED}║ Patterns are designed for source code — scanning raw APK       ║${RESET}"
        echo -e "${RED}║ resources (XML, assets, configs) only. Findings will be        ║${RESET}"
        echo -e "${RED}║ severely limited and a clean result does NOT mean the app      ║${RESET}"
        echo -e "${RED}║ is safe. Install jadx for a meaningful scan:                   ║${RESET}"
        echo -e "${RED}║   https://github.com/skylot/jadx/releases                     ║${RESET}"
        echo -e "${RED}╚════════════════════════════════════════════════════════════════╝${RESET}"
        echo -e ""
    fi

    scan_dir "$SRC_DIR" "$OUT_JSON" "$JADX_OK"
    exit 0
fi

usage