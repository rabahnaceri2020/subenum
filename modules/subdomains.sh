#!/bin/bash
# shellcheck disable=SC2154  # Variables defined in subenum.cfg
# subenum - Subdomain enumeration module
# Adapted from reconFTW modules/subdomains.sh — contains ONLY the methods that
# discover subdomains (no web probing, no screenshots, no OSINT, no takeover/S3).
#
# Methods:
#   sub_passive           Passive sources (subfinder, ip.thc.org)
#   sub_crt               Certificate transparency (crt.name, bgp.he.net)
#   sub_active            DNS resolution of passive results (puredns/dnsx)
#   sub_tls               TLS certificate SAN/CN grabbing (tlsx)
#   sub_noerror           DNS NOERROR brute force (dnsx)
#   sub_srv               SRV record enumeration (dnsx)
#   sub_dns               DNS recon + PTR pivots (--deep only; dnsx, hakip2host)
#   sub_brute             DNS brute force (puredns/dnsx + wordlist)
#   sub_ns_delegation     NS delegation + AXFR on delegated zones (--deep only)
#   sub_permut            DNS permutations (gotator, 2 rounds; --deep only)
#   sub_regex_permut      Permutations by regex analysis (regulator; --deep only)
#   sub_ia_permut         Permutations by AI analysis (subwiz; --deep only)
#   sub_recursive_passive Recursive passive enumeration (dsieve + subfinder)
#   sub_recursive_brute   Recursive brute force + permutations
#
# Helpers: deep_wildcard_filter, _is_sensitive_domain
# This file is sourced by subenum.sh - do not execute directly
[[ -z "${SCRIPTPATH:-}" ]] && {
    echo "Error: This module must be sourced by subenum.sh" >&2
    exit 1
}

###############################################################################
# Helper Functions
###############################################################################

# Deep wildcard detection - filters wildcards at all subdomain levels
# Based on DEF CON Subdomain Enumeration techniques
# Usage: deep_wildcard_filter input_file output_file
# Returns: 0 on success, writes filtered results to output_file
deep_wildcard_filter() {
    local input_file="$1"
    local output_file="$2"
    local max_iterations=5
    local iteration=0
    local wildcards_found=1

    if [[ ! -s "$input_file" ]]; then
        touch "$output_file"
        return 0
    fi

    # Copy input to working file
    cp "$input_file" ".tmp/dwf_working.txt"
    : >".tmp/dwf_wildcards.txt"

    [[ "${OUTPUT_VERBOSITY:-1}" -ge 2 ]] && \
        printf "%b[*] Running deep wildcard detection (max %d iterations)%b\n" "$bblue" "$max_iterations" "$reset"

    while [[ $wildcards_found -gt 0 ]] && [[ $iteration -lt $max_iterations ]]; do
        ((iteration++))
        wildcards_found=0

        # Extract unique parent domains at each level
        : >".tmp/dwf_parents.txt"
        while IFS= read -r subdomain; do
            [[ "$subdomain" == "$domain" ]] && continue

            local parent
            parent="${subdomain#*.}"

            if [[ "$parent" == *".$domain" ]] || [[ "$parent" == "$domain" ]]; then
                echo "$parent" >>".tmp/dwf_parents.txt"
            fi
        done <".tmp/dwf_working.txt"

        sort -u ".tmp/dwf_parents.txt" -o ".tmp/dwf_parents_unique.txt"

        if [[ -s ".tmp/dwf_wildcards.txt" ]]; then
            grep -v -F -f ".tmp/dwf_wildcards.txt" ".tmp/dwf_parents_unique.txt" 2>/dev/null >".tmp/dwf_parents_check.txt" || true
        else
            cp ".tmp/dwf_parents_unique.txt" ".tmp/dwf_parents_check.txt"
        fi

        grep -v "^${domain}$" ".tmp/dwf_parents_check.txt" >".tmp/dwf_parents_final.txt" 2>/dev/null || true

        if [[ ! -s ".tmp/dwf_parents_final.txt" ]]; then
            break
        fi

        : >".tmp/dwf_probes.txt"
        while IFS= read -r parent; do
            local random_str
            random_str=$(head -c 100 /dev/urandom 2>/dev/null | LC_ALL=C tr -dc 'a-z0-9' | head -c 12)
            echo "${random_str}.${parent}" >>".tmp/dwf_probes.txt"
        done <".tmp/dwf_parents_final.txt"

        if [[ -s ".tmp/dwf_probes.txt" ]]; then
            run_command dnsx -silent -retry 2 -r "$resolvers_trusted" <".tmp/dwf_probes.txt" >".tmp/dwf_resolved_probes.txt" 2>/dev/null || true

            if [[ -s ".tmp/dwf_resolved_probes.txt" ]]; then
                while IFS= read -r resolved_probe; do
                    local wildcard_parent
                    wildcard_parent="${resolved_probe#*.}"
                    echo "$wildcard_parent" >>".tmp/dwf_new_wildcards.txt"
                    ((wildcards_found++))
                done <".tmp/dwf_resolved_probes.txt"

                if [[ -s ".tmp/dwf_new_wildcards.txt" ]]; then
                    sort -u ".tmp/dwf_new_wildcards.txt" >>".tmp/dwf_wildcards.txt"
                    sort -u ".tmp/dwf_wildcards.txt" -o ".tmp/dwf_wildcards.txt"
                    rm -f ".tmp/dwf_new_wildcards.txt"

                    awk '{print "\\." $0 "$"; print "^" $0 "$"}' ".tmp/dwf_wildcards.txt" >".tmp/dwf_grep_patterns.txt"
                    grep -vEf ".tmp/dwf_grep_patterns.txt" ".tmp/dwf_working.txt" >".tmp/dwf_filtered.txt" || true
                    mv ".tmp/dwf_filtered.txt" ".tmp/dwf_working.txt"
                    rm -f ".tmp/dwf_grep_patterns.txt"
                fi
            fi
        fi

        [[ "${OUTPUT_VERBOSITY:-1}" -ge 2 ]] && \
            printf "%b    Iteration %d: found %d new wildcard parent(s)%b\n" "$yellow" "$iteration" "$wildcards_found" "$reset"
    done

    cp ".tmp/dwf_working.txt" "$output_file"

    local original_count filtered_count wildcards_count
    original_count=$(wc -l <"$input_file" | tr -d ' ')
    filtered_count=$(wc -l <"$output_file" | tr -d ' ')
    wildcards_count=$(wc -l <".tmp/dwf_wildcards.txt" 2>/dev/null | tr -d ' ' || echo 0)
    local removed=$((original_count - filtered_count))

    [[ "${OUTPUT_VERBOSITY:-1}" -ge 2 ]] && \
        printf "%b[*] Deep wildcard filter: %d wildcards detected, %d subdomains removed (%d -> %d)%b\n" \
            "$bgreen" "$wildcards_count" "$removed" "$original_count" "$filtered_count" "$reset"

    if [[ -s ".tmp/dwf_wildcards.txt" ]]; then
        cp ".tmp/dwf_wildcards.txt" "subdomains/wildcards_detected.txt"
    fi

    rm -f ".tmp/dwf_"*.txt

    return 0
}

# Check if a domain matches sensitive domain patterns
# Usage: _is_sensitive_domain domain patterns_file
# Returns: 0 if domain is sensitive, 1 if not
_is_sensitive_domain() {
    local check_domain="$1"
    local patterns_file="$2"

    [[ ! -s "$patterns_file" ]] && return 1

    while IFS= read -r pattern; do
        [[ -z "$pattern" ]] && continue
        [[ "$pattern" =~ ^[[:space:]]*# ]] && continue

        pattern=$(echo "$pattern" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [[ -z "$pattern" ]] && continue

        if [[ "$pattern" == \*.* ]]; then
            local suffix="${pattern#\*.}"
            if [[ "$check_domain" == *".$suffix" ]] || [[ "$check_domain" == "$suffix" ]]; then
                return 0
            fi
        else
            if [[ "$check_domain" == "$pattern" ]] || [[ "$check_domain" == *".$pattern" ]]; then
                return 0
            fi
        fi
    done < "$patterns_file"

    return 1
}

# Cap the subdomain list fed to enrichment methods (non-DEEP) so big targets
# stay fast. Prints the (possibly truncated) list to stdout.
_enrich_input() {
    local file="$1"
    local max="${ENRICH_MAX_SUBS:-3000}"
    [[ "$max" =~ ^[0-9]+$ ]] || max=3000
    if [[ "${DEEP:-false}" == true ]] || (( max == 0 )); then
        cat "$file"
    else
        head -n "$max" "$file"
    fi
}

# Run a command through run_command with an optional hard timeout.
# Usage: _run_timed_command <timeout> <cmd> [args...]
_run_timed_command() {
    local t="$1"
    shift
    if [[ -n "${TIMEOUT_CMD:-}" ]] && [[ -n "$t" ]] && [[ "$t" != "0" ]]; then
        run_command "$TIMEOUT_CMD" -k 10s "$t" "$@"
    else
        run_command "$@"
    fi
}

# Publish DNS records only after a complete, valid run. dnsx appends to -o,
# so use a fresh file beside the destination for every run and retain failed
# output for diagnosis without damaging the last successful result.
# Usage: _collect_dns_records <input_file> <output_file>
_collect_dns_records() {
    local input_file="$1" output_file="$2"
    local temp_file rc=0 message
    local -a dns_command=(dnsx -r "$resolvers_trusted" -recon -silent -retry 3 -json)

    # Dry-run wrappers do not consume stdin: avoid a pipe that could SIGPIPE,
    # and do not create, validate, or replace any DNS output.
    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        _run_timed_command "${DNS_RECON_TIMEOUT:-5m}" "${dns_command[@]}" \
            -o "$output_file" 2>>"$LOGFILE" >/dev/null
        return $?
    fi

    if ! temp_file=$(mktemp "${output_file}.tmp.XXXXXX"); then
        _print_msg WARN "Failed to create temporary DNS output for ${output_file}."
        return 1
    fi

    _enrich_input "$input_file" | _run_timed_command "${DNS_RECON_TIMEOUT:-5m}" \
        "${dns_command[@]}" -o "$temp_file" 2>>"$LOGFILE" >/dev/null || rc=$?

    if ((rc != 0)); then
        if ((rc == 124)); then
            message="DNS recon timed out after ${DNS_RECON_TIMEOUT:-5m} (exit ${rc})"
        else
            message="DNS recon failed (exit ${rc})"
        fi
        message+="; previous output unchanged; partial output: ${temp_file}"
        _print_msg WARN "$message"
        log_note "$message" "${FUNCNAME[0]}" "${LINENO}"
        return "$rc"
    fi

    if ! jq -n 'reduce inputs as $record (null;
        if ($record | type) == "object" then . else error("expected a DNS JSON object") end
        ) | empty' "$temp_file" >/dev/null 2>>"$LOGFILE"; then
        message="Invalid DNS JSON; previous output unchanged; inspect ${temp_file}"
        _print_msg WARN "$message"
        log_note "$message" "${FUNCNAME[0]}" "${LINENO}"
        return 1
    fi

    if [[ -d "$output_file" ]] || ! mv -- "$temp_file" "$output_file"; then
        message="Failed to publish DNS output; validated records retained at ${temp_file}"
        _print_msg WARN "$message"
        log_note "$message" "${FUNCNAME[0]}" "${LINENO}"
        return 1
    fi
    return 0
}

# Initialize subdomain enumeration environment
# Usage: _subdomains_init
_subdomains_init() {
    if ! ensure_dirs .tmp subdomains; then
        return 1
    fi

    # Escape domain for safe use in grep regex (dots are literal, not wildcards)
    DOMAIN_ESCAPED=$(escape_domain_regex "$domain")
    DOMAIN_MATCH_REGEX=$(domain_match_regex "$domain")

    # Check for sensitive domain exclusion
    if [[ "${EXCLUDE_SENSITIVE:-false}" == true ]]; then
        local sensitive_file="${SCRIPTPATH}/resources/config/sensitive_domains.txt"
        if [[ -s "$sensitive_file" ]]; then
            if _is_sensitive_domain "$domain" "$sensitive_file"; then
                _print_status FAIL "Sensitive domain" "0s"
                _print_msg WARN "Domain '${domain}' matches sensitive pattern. Set EXCLUDE_SENSITIVE=false to override."
                return 1
            fi
        fi
    fi

    # Backup existing results so finalize can compute the delta for this run
    safe_backup "subdomains/subdomains.txt" ".tmp/subdomains_old.txt"

    # Update resolvers if needed
    if { [[ ! -f "$called_fn_dir/.sub_active" ]] || [[ ! -f "$called_fn_dir/.sub_brute" ]] || \
         [[ ! -f "$called_fn_dir/.sub_permut" ]] || [[ ! -f "$called_fn_dir/.sub_recursive_brute" ]]; } || \
       [[ $DIFF == true ]]; then
        resolvers_update || return 1
    fi

    # Add in-scope subdomains
    [[ -s $inScope_file ]] && cat "$inScope_file" | anew -q subdomains/subdomains.txt

    return 0
}

# Run subdomain enumeration functions (sequential or parallel)
# Usage: _subdomains_enumerate [--parallel]
_subdomains_enumerate() {
    local use_parallel="${1:-}"

    if [[ $domain =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ $SUBDOMAINS_GENERAL != true ]]; then
        notification "IP/CIDR detected, subdomains search skipped" "info"
        printf "%b\n" "$domain" | anew -q subdomains/subdomains.txt
        return 0
    fi

    if [[ "$use_parallel" == "--parallel" ]] && declare -f parallel_funcs &>/dev/null; then
        # Parallel execution using lib/parallel.sh
        [[ "${OUTPUT_VERBOSITY:-1}" -ge 2 ]] && printf "%b[*] Running subdomain enumeration in parallel mode%b\n" "$bblue" "$reset"

        # Phase 1: Passive sources (all can run in parallel)
        parallel_funcs "${PAR_SUB_PASSIVE_GROUP_SIZE:-4}" sub_passive sub_crt
        local sub_g1_rc=$?
        if ((sub_g1_rc > 0)); then
            if [[ "${CONTINUE_ON_TOOL_ERROR:-true}" == "true" ]]; then
                notification "Parallel subdomain passive phase completed with ${sub_g1_rc} warning(s); continuing" warn
            else
                notification "Parallel subdomain batch failed (passive)" error
                return 1
            fi
        fi

        # Phase 2: Active base list (must complete before dependent phases)
        sub_active
        local sub_g2_rc=$?
        if ((sub_g2_rc > 0)); then
            if [[ "${CONTINUE_ON_TOOL_ERROR:-true}" == "true" ]]; then
                notification "sub_active completed with warning(s); continuing with dependent subdomain phases" warn
            else
                notification "sub_active failed" error
                return 1
            fi
        fi

        # Phase 3: Brute force — sequential (resource-intensive, shared artifacts)
        local sub_g3_rc=0
        local -a sub_g3_funcs=(
            sub_brute
            sub_permut
            sub_regex_permut
            sub_ia_permut
        )
        local sub_g3_fn
        for sub_g3_fn in "${sub_g3_funcs[@]}"; do
            "$sub_g3_fn"
            sub_g3_rc=$?
            if ((sub_g3_rc > 0)); then
                if [[ "${CONTINUE_ON_TOOL_ERROR:-true}" == "true" ]]; then
                    notification "Subdomain brute phase: ${sub_g3_fn} failed (rc=${sub_g3_rc}); continuing" warn
                else
                    notification "Subdomain brute phase failed (${sub_g3_fn}, rc=${sub_g3_rc})" error
                    return 1
                fi
            fi
        done

        # Phase 4: Dependent active enrichment (runs after sub_active is ready)
        parallel_funcs "${PAR_SUB_DEP_ACTIVE_GROUP_SIZE:-3}" sub_noerror sub_dns sub_srv
        local sub_g4_rc=$?
        if ((sub_g4_rc > 0)); then
            if [[ "${CONTINUE_ON_TOOL_ERROR:-true}" == "true" ]]; then
                notification "Parallel subdomain dependent active phase completed with ${sub_g4_rc} warning(s); continuing" warn
            else
                notification "Parallel subdomain batch failed (dependent active)" error
                return 1
            fi
        fi

        # Phase 5: Post-active analysis (depends on active/enrichment results)
        parallel_funcs "${PAR_SUB_POST_ACTIVE_GROUP_SIZE:-2}" sub_tls sub_ns_delegation
        local sub_g5_rc=$?
        if ((sub_g5_rc > 0)); then
            if [[ "${CONTINUE_ON_TOOL_ERROR:-true}" == "true" ]]; then
                notification "Parallel subdomain post-active phase completed with ${sub_g5_rc} warning(s); continuing" warn
            else
                notification "Parallel subdomain batch failed (post-active)" error
                return 1
            fi
        fi

        # Phase 6: Recursive (sequential - depends on previous results)
        sub_recursive_passive
        sub_recursive_brute
    else
        # Sequential execution
        sub_passive
        sub_crt
        sub_active
        sub_tls
        sub_noerror
        sub_srv
        sub_brute
        sub_permut
        sub_regex_permut
        sub_ia_permut
        sub_recursive_passive
        sub_recursive_brute
        sub_dns
        sub_ns_delegation
    fi
}

# Process and finalize subdomain results
# Usage: _subdomains_finalize
_subdomains_finalize() {
    # Remove out-of-scope entries
    if [[ -s "subdomains/subdomains.txt" ]] && [[ -s $outOfScope_file ]]; then
        deleteOutScoped "$outOfScope_file" "subdomains/subdomains.txt"
    fi

    # Apply deep wildcard filtering if enabled
    if [[ "${DEEP_WILDCARD_FILTER:-false}" == true ]] && [[ -s "subdomains/subdomains.txt" ]]; then
        deep_wildcard_filter "subdomains/subdomains.txt" "subdomains/subdomains_filtered.txt"
        if [[ -s "subdomains/subdomains_filtered.txt" ]]; then
            mv "subdomains/subdomains_filtered.txt" "subdomains/subdomains.txt"
        fi
    fi

    # Persist the delta versus the previous run (if any)
    : >"subdomains/subdomains_new.txt"
    if [[ -s ".tmp/subdomains_old.txt" ]]; then
        comm -13 <(sort -u ".tmp/subdomains_old.txt") <(sort -u "subdomains/subdomains.txt" 2>/dev/null) \
            | sed '/^$/d' >"subdomains/subdomains_new.txt" || true
    else
        cp "subdomains/subdomains.txt" "subdomains/subdomains_new.txt" 2>/dev/null || true
    fi

    # Display results
    TOTAL_SUBS=$(sed '/^$/d' "subdomains/subdomains.txt" 2>/dev/null | wc -l | tr -d ' ')
    NEW_SUBS=$(sed '/^$/d' "subdomains/subdomains_new.txt" 2>/dev/null | wc -l | tr -d ' ')

    if [[ "${OUTPUT_VERBOSITY:-1}" -ge 1 ]]; then
        _print_status OK "subdomains_full" "0s"
        print_artifacts "${TOTAL_SUBS} found (${NEW_SUBS:-0} new) -> subdomains/subdomains.txt"
    fi
}

###############################################################################
# Main Subdomain Functions
###############################################################################

# Main subdomain enumeration orchestrator
# Usage: subdomains_full
# Uses PARALLEL_MODE global variable if set
function subdomains_full() {
    # Parallel mode is enabled by default; use PARALLEL_MODE=false to disable
    local parallel_flag="--parallel"
    [[ "${PARALLEL_MODE:-true}" == "false" ]] && parallel_flag=""

    # Initialize
    _subdomains_init || return 1

    # Enumerate
    _subdomains_enumerate "$parallel_flag"

    # Finalize
    _subdomains_finalize
}

function sub_passive() {

    ensure_dirs .tmp subdomains

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ $SUBPASSIVE == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Passive Subdomain Enumeration"

        run_command subfinder -all -d "$domain" -max-time "$SUBFINDER_ENUM_TIMEOUT" -silent -o .tmp/subfinder_psub.txt 2>>"$LOGFILE" >/dev/null
        run_command curl -s https://ip.thc.org/sb/$domain | grep -v ";;" | anew -q .tmp/subfinder_psub.txt 2>>"$LOGFILE" >/dev/null

        if [[ $INSCOPE == true ]]; then
            check_inscope .tmp/subfinder_psub.txt 2>>"$LOGFILE" >/dev/null
        fi

        if ! NUMOFLINES=$(find .tmp -type f -iname "*_psub.txt" -exec cat {} + | sed "s/^\*\.//" | anew .tmp/passive_subs.txt | sed '/^$/d' | wc -l); then
            NUMOFLINES=0
        fi
        end_subfunc "${NUMOFLINES} new subs (passive)" "${FUNCNAME[0]}"

    else
        if [[ $SUBPASSIVE == false ]]; then
            skip_notification "disabled"
        else
            skip_notification "processed"
        fi
    fi

}

function sub_crt() {

    ensure_dirs .tmp subdomains

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ $SUBCRT == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Crtsh Subdomain Enumeration"

        : >.tmp/crtsh_subdomains.txt
        : >.tmp/crtsh_subs_tmp.txt

        if [[ "${DRY_RUN:-false}" == "true" ]]; then
            run_command curl -s "https://crt.name/v1/search?apex=$domain" >/dev/null
            run_command curl -s "https://bgp.he.net/certs/api/list?domain=$domain" >/dev/null
            end_subfunc "0 new subs (cert transparency)" "${FUNCNAME[0]}" "SKIP"
            return
        fi

        # Query crt.name for certificate transparency subdomains (plain-text list)
        if [[ ${DNS_TIME_FENCE_DAYS:-0} -gt 0 ]]; then
            [[ "${OUTPUT_VERBOSITY:-1}" -ge 2 ]] && \
                _print_msg WARN "Time fencing is not supported by crt.name; skipping date filter"
        fi
        if ! run_command curl -s "https://crt.name/v1/search?apex=$domain" 2>>"$LOGFILE" \
            | sed -e 's/^\*\.//' -e '/^$/d' >.tmp/crtsh_subdomains.txt; then
            log_note "sub_crt: crt.name source returned no results; continuing with fallback sources" "${FUNCNAME[0]}" "${LINENO}"
        fi

        run_command curl -s "https://bgp.he.net/certs/api/list?domain=$domain" \
            | jq -r 'try .domains[]?.domain // empty' 2>>"$LOGFILE" \
            | sed -e 's/^\*\.//' \
            | anew -q .tmp/crtsh_subdomains.txt || true

        # Use anew to get new subdomains
        if [[ -s ".tmp/crtsh_subdomains.txt" ]]; then
            anew -q .tmp/crtsh_subs_tmp.txt <.tmp/crtsh_subdomains.txt || true
        fi
        # If INSCOPE is true, check inscope
        if [[ $INSCOPE == true ]]; then
            if ! check_inscope .tmp/crtsh_subs_tmp.txt 2>>"$LOGFILE" >/dev/null; then
                print_warnf "check_inscope command failed."
                return 1
            fi
        fi

        # Process subdomains and append new ones to .tmp/crtsh_subs.txt, count new lines
        if ! NUMOFLINES=$(sed 's/^\*\.//' .tmp/crtsh_subs_tmp.txt | sed '/^$/d' | anew .tmp/crtsh_subs.txt | wc -l); then
            NUMOFLINES=0
        fi

        end_subfunc "${NUMOFLINES} new subs (cert transparency)" "${FUNCNAME[0]}"
    else
        if [[ $SUBCRT == false ]]; then
            skip_notification "disabled"
        else
            skip_notification "processed"
        fi
    fi
}

function sub_active() {
    if [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Active Subdomain Enumeration"

        if [[ "${DRY_RUN:-false}" == "true" ]]; then
            end_subfunc "DNS resolution from passive (dry-run)" "${FUNCNAME[0]}"
            return 0
        fi
        if ! ensure_dirs .tmp subdomains || ! : >.tmp/subdomains_tmp.txt; then
            end_subfunc "Failed to reset active DNS output" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi

        # Combine subdomain files into subs_no_resolved.txt
        if ! find .tmp -type f -iname "*_subs.txt" -exec cat {} + | anew -q .tmp/subs_no_resolved.txt; then
            print_warnf "Failed to collect subdomains into subs_no_resolved.txt."
            end_subfunc "Failed to collect passive DNS candidates" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi

        # Delete out-of-scope domains if outOfScope_file exists
        if [[ -s $outOfScope_file ]]; then
            if ! deleteOutScoped "$outOfScope_file" .tmp/subs_no_resolved.txt; then
                print_warnf "deleteOutScoped command failed."
                end_subfunc "Failed to filter passive DNS candidates" "${FUNCNAME[0]}" "FAIL"
                return 1
            fi
        fi

        [[ $RESOLVER_IQ == true ]] && resolvers_optimize_local

        # Resolve subdomains using puredns/dnsx; partial failures stay retryable.
        if [[ -s ".tmp/subs_no_resolved.txt" ]]; then
            local resolve_rc=0
            _resolve_domains .tmp/subs_no_resolved.txt .tmp/subdomains_tmp.txt || resolve_rc=$?
            if ((resolve_rc != 0)); then
                end_subfunc "Active DNS resolution incomplete (exit ${resolve_rc})" "${FUNCNAME[0]}" "FAIL"
                return "$resolve_rc"
            fi
        fi

        echo "$domain" | run_command dnsx -retry 3 -silent -r "$resolvers_trusted" \
            2>>"$LOGFILE" | anew -q .tmp/subdomains_tmp.txt

        # If INSCOPE is true, check inscope
        if [[ $INSCOPE == true ]] && [[ -s ".tmp/subdomains_tmp.txt" ]]; then
            if ! check_inscope .tmp/subdomains_tmp.txt 2>>"$LOGFILE" >/dev/null; then
                print_warnf "check_inscope command failed."
            fi
        fi

        local candidate_count=0
        local matched_count=0
        if [[ -s ".tmp/subdomains_tmp.txt" ]]; then
            candidate_count=$(wc -l <.tmp/subdomains_tmp.txt 2>/dev/null | tr -d ' ')
            grep -E "$DOMAIN_MATCH_REGEX" .tmp/subdomains_tmp.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\.\-]+\.)+[a-zA-Z]{1,}$' \
                | sed '/^$/d' > .tmp/sub_active_matched.txt || true
            matched_count=$(wc -l <.tmp/sub_active_matched.txt 2>/dev/null | tr -d ' ')
            NUMOFLINES=$(anew subdomains/subdomains.txt <.tmp/sub_active_matched.txt | sed '/^$/d' | wc -l | tr -d ' ' || true)
            rm -f .tmp/sub_active_matched.txt
            [[ "$matched_count" =~ ^[0-9]+$ ]] || matched_count=0
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
        else
            NUMOFLINES=0
            _print_msg WARN "No candidate subdomains produced by sub_active; continuing."
        fi
        log_note "sub_active counts: candidates=${candidate_count:-0} matched=${matched_count:-0} added=${NUMOFLINES:-0}" "${FUNCNAME[0]}" "${LINENO}"

        end_subfunc "${NUMOFLINES} subs DNS resolved from passive" "${FUNCNAME[0]}"
    else
        skip_notification "processed"
    fi
}

function sub_tls() {
    ensure_dirs .tmp subdomains

    if ! _method_selected "${FUNCNAME[0]}"; then
        skip_notification "mode"
        return 0
    fi

    if [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: TLS Active Subdomain Enumeration"

        if [[ "${DRY_RUN:-false}" == "true" ]]; then
            end_subfunc "TLS enumeration (dry-run)" "${FUNCNAME[0]}"
            return 0
        fi
        # All three files belong to this run, including the deep-mode -o output.
        if ! { : >.tmp/subdomains_tlsx.txt && : >.tmp/subdomains_tlsx_clean.txt && : >.tmp/subdomains_tlsx_resolved.txt; }; then
            end_subfunc "Failed to reset TLS candidate files" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi
        if [[ ! -s "subdomains/subdomains.txt" ]]; then
            _print_msg WARN "No subdomains available for TLS enumeration; skipping."
            end_subfunc "0 new subs (tls active enum)" "${FUNCNAME[0]}" "SKIP_NOINPUT"
            return 0
        fi

        print_notice RUN "sub_tls" "grabbing TLS certificates"
        local tls_rc=0
        if [[ "${DEEP:-false}" == true ]]; then
            _enrich_input subdomains/subdomains.txt | _run_timed_command "${TLS_ENUM_TIMEOUT:-5m}" tlsx -san -cn -silent -ro -c "$TLSX_THREADS" \
                -p "$TLS_PORTS" -o .tmp/subdomains_tlsx.txt 2>>"$LOGFILE" >/dev/null || tls_rc=$?
        else
            _enrich_input subdomains/subdomains.txt | _run_timed_command "${TLS_ENUM_TIMEOUT:-5m}" tlsx -san -cn -silent -ro -c "$TLSX_THREADS" >.tmp/subdomains_tlsx.txt 2>>"$LOGFILE" || tls_rc=$?
        fi
        if ((tls_rc != 0)); then
            end_subfunc "TLS collection incomplete (exit ${tls_rc})" "${FUNCNAME[0]}" "FAIL"
            return "$tls_rc"
        fi

        if [[ -s ".tmp/subdomains_tlsx.txt" ]]; then
            # tlsx outputs plain domain names (not URLs), so match domains directly
            grep -E "$DOMAIN_MATCH_REGEX" .tmp/subdomains_tlsx.txt \
                | sed "s/|__ //" \
                | grep -aEo '[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' \
                | sed '/^$/d' \
                | anew -q .tmp/subdomains_tlsx_clean.txt || true
        fi

        [[ $RESOLVER_IQ == true ]] && resolvers_optimize_local
        if [[ -s ".tmp/subdomains_tlsx_clean.txt" ]]; then
            local resolve_rc=0
            _resolve_domains .tmp/subdomains_tlsx_clean.txt .tmp/subdomains_tlsx_resolved.txt || resolve_rc=$?
            if ((resolve_rc != 0)); then
                end_subfunc "TLS DNS resolution incomplete (exit ${resolve_rc})" "${FUNCNAME[0]}" "FAIL"
                return "$resolve_rc"
            fi
        fi

        if [[ $INSCOPE == true ]]; then
            if ! check_inscope .tmp/subdomains_tlsx_resolved.txt 2>>"$LOGFILE" >/dev/null; then
                print_warnf "check_inscope command failed."
                end_subfunc "Failed to filter TLS results to scope" "${FUNCNAME[0]}" "FAIL"
                return 1
            fi
        fi

        touch .tmp/subdomains_tlsx_resolved.txt

        NUMOFLINES=$(anew subdomains/subdomains.txt <.tmp/subdomains_tlsx_resolved.txt | sed '/^$/d' | wc -l | tr -d ' ' || true)
        [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0

        end_subfunc "${NUMOFLINES} new subs (tls active enum)" "${FUNCNAME[0]}"
    else
        skip_notification "processed"
    fi
}

function sub_noerror() {

    ensure_dirs .tmp subdomains

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ $SUBNOERROR == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Checking NOERROR DNS response"

        random_subdomain="${RANDOM}thistotallynotexist${RANDOM}.$domain"
        dns_response=$(echo "$random_subdomain" | run_command dnsx -r "$resolvers" -rcode noerror,nxdomain -retry 3 -silent 2>>"$LOGFILE" | cut -d' ' -f2)

        if [[ $dns_response == "[NXDOMAIN]" ]]; then

            # NOERROR brute force complements sub_brute; it is not a second
            # full brute-force pass. Even in --deep it uses the normal list and
            # a hard timeout: repeating the huge wordlist here costs hours on
            # large targets while adding very few subdomains.
            local wordlist="$subs_wordlist"
            if [[ ! -s "$wordlist" || ! -r "$wordlist" ]]; then
                _print_msg WARN "NOERROR wordlist missing or unreadable: $wordlist; skipping."
                end_subfunc "0 new subs (DNS noerror - missing wordlist)" "${FUNCNAME[0]}" "SKIP_NOINPUT"
                return 0
            fi

            local noerror_timeout="${DNS_NOERROR_TIMEOUT:-15m}"

            if [[ "${DRY_RUN:-false}" == "true" ]]; then
                _run_timed_command "$noerror_timeout" dnsx -d "$domain" -r "$resolvers" -silent \
                    -rcode noerror -w "$wordlist" 2>>"$LOGFILE"
                end_subfunc "DNS noerror (dry-run)" "${FUNCNAME[0]}"
                return 0
            fi

            local noerror_rc=0 noerror_raw
            noerror_raw=$(mktemp .tmp/subs_noerror.raw.XXXXXX) || {
                end_subfunc "Failed to create NOERROR scratch file" "${FUNCNAME[0]}" "FAIL"
                return 1
            }
            _run_timed_command "$noerror_timeout" dnsx -d "$domain" -r "$resolvers" -silent \
                -rcode noerror -w "$wordlist" >"$noerror_raw" 2>>"$LOGFILE"
            noerror_rc=$?

            cut -d' ' -f1 "$noerror_raw" 2>/dev/null | anew -q .tmp/subs_noerror.txt >/dev/null || true

            if [[ $INSCOPE == true ]]; then
                if ! check_inscope .tmp/subs_noerror.txt 2>>"$LOGFILE" >/dev/null; then
                    print_warnf "check_inscope command failed."
                    rm -f -- "$noerror_raw"
                    return 1
                fi
            fi

            NUMOFLINES=$(grep -E "$DOMAIN_MATCH_REGEX" .tmp/subs_noerror.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\.\-]+\.)+[a-zA-Z]{1,}$' \
                | sed 's/^\*\.//' | anew subdomains/subdomains.txt | sed '/^$/d' | wc -l | tr -d ' ' || true)
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0

            rm -f -- "$noerror_raw"

            if (( noerror_rc == 124 )); then
                _print_msg WARN "NOERROR check capped at ${noerror_timeout}; partial matches kept."
                end_subfunc "${NUMOFLINES} new subs (DNS noerror, timeout)" "${FUNCNAME[0]}" "FAIL"
                return 124
            elif (( noerror_rc != 0 )); then
                _print_msg WARN "NOERROR check failed (exit ${noerror_rc}); partial matches kept."
                end_subfunc "${NUMOFLINES} new subs (DNS noerror, error)" "${FUNCNAME[0]}" "FAIL"
                return "$noerror_rc"
            fi

            end_subfunc "${NUMOFLINES} new subs (DNS noerror)" "${FUNCNAME[0]}"

        else
            _print_msg WARN "Detected DNSSEC black lies, skipping this technique."
            end_subfunc "DNSSEC black lies detected, sub_noerror skipped." "${FUNCNAME[0]}"
        fi

    else
        if [[ $SUBNOERROR == false ]]; then
            skip_notification "disabled"
        else
            skip_notification "processed"
        fi
    fi

}

function sub_srv() {
    ensure_dirs .tmp subdomains

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ ${SRV_ENUM:-true} == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: SRV Record Enumeration"

        local srv_prefixes="${WORDLISTS_DIR}/srv_prefixes.txt"
        if [[ ! -s "$srv_prefixes" ]]; then
            _print_msg WARN "SRV prefixes file not found: ${srv_prefixes}; skipping."
            end_subfunc "0 new subs (srv enum)" "${FUNCNAME[0]}" "SKIP"
            return
        fi

        : >.tmp/srv_queries.txt
        while IFS= read -r prefix; do
            [[ -z "$prefix" || "$prefix" =~ ^[[:space:]]*# ]] && continue
            printf '%s.%s\n' "$prefix" "$domain" >> .tmp/srv_queries.txt
        done < "$srv_prefixes"

        if [[ ! -s ".tmp/srv_queries.txt" ]]; then
            end_subfunc "0 new subs (srv enum)" "${FUNCNAME[0]}" "SKIP"
            return
        fi

        : >.tmp/srv_results_raw.txt
        run_command dnsx -srv -resp -silent -retry 2 \
            -t "${DNSX_THREADS:-100}" -rl "${DNSX_RATE_LIMIT:-500}" \
            -r "$resolvers_trusted" \
            <.tmp/srv_queries.txt >.tmp/srv_results_raw.txt 2>>"$LOGFILE" || true

        : >.tmp/srv_hosts.txt
        if [[ -s ".tmp/srv_results_raw.txt" ]]; then
            cp .tmp/srv_results_raw.txt subdomains/srv_records.txt

            grep -aoE '[a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+' .tmp/srv_results_raw.txt \
                | sed -e 's/\.$//' -e '/^$/d' \
                | grep -E '^([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}$' \
                | grep -E "$DOMAIN_MATCH_REGEX" \
                | sort -u >.tmp/srv_hosts.txt || true
        fi

        if [[ $INSCOPE == true ]] && [[ -s ".tmp/srv_hosts.txt" ]]; then
            if ! check_inscope .tmp/srv_hosts.txt 2>>"$LOGFILE" >/dev/null; then
                print_warnf "check_inscope command failed."
            fi
        fi

        NUMOFLINES=0
        if [[ -s ".tmp/srv_hosts.txt" ]]; then
            NUMOFLINES=$(anew subdomains/subdomains.txt <.tmp/srv_hosts.txt | sed '/^$/d' | wc -l | tr -d ' ' || true)
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
        fi

        end_subfunc "${NUMOFLINES} new subs (srv enum)" "${FUNCNAME[0]}"
    else
        if [[ ${SRV_ENUM:-true} == false ]]; then
            skip_notification "disabled"
        else
            skip_notification "processed"
        fi
    fi
}

function sub_dns() {
    # DNS record enrichment and reverse pivots are opt-in via --deep.
    if [[ "${DEEP:-false}" != "true" ]]; then
        skip_notification "mode"
        return 0
    fi

    if ! _method_selected "${FUNCNAME[0]}"; then
        skip_notification "mode"
        return 0
    fi

    if [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: DNS Subdomain Enumeration and PTR search"

        if ! ensure_dirs .tmp subdomains; then
            end_subfunc "Failed to create DNS output directories" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi
        if [[ ! -s "subdomains/subdomains.txt" ]]; then
            end_subfunc "0 new subs (dns resolution)" "${FUNCNAME[0]}" "SKIP_NOINPUT"
            return 0
        fi

        # dnsx -recon issues several queries per host against the small trusted
        # resolver pool; on large lists it only burns the whole budget and then
        # fails. Skip it instead of wasting the timeout.
        local dns_max="${DNS_RECON_MAX_SUBS:-2000}"
        local dns_subs
        dns_subs=$(wc -l <"subdomains/subdomains.txt" 2>/dev/null | tr -d ' ')
        [[ "$dns_subs" =~ ^[0-9]+$ ]] || dns_subs=0
        if [[ "$dns_max" =~ ^[0-9]+$ ]] && (( dns_max > 0 && dns_subs > dns_max )); then
            _print_msg WARN "Skipping DNS recon: ${dns_subs} subdomains exceeds DNS_RECON_MAX_SUBS=${dns_max}."
            end_subfunc "Skipped DNS recon (${dns_subs} subdomains > ${dns_max})" "${FUNCNAME[0]}" "SKIP"
            return 0
        fi

        print_notice RUN "sub_dns" "collecting DNS records (dnsx -recon)"
        local dns_rc=0
        _collect_dns_records "subdomains/subdomains.txt" "subdomains/subdomains_dnsregs.json" || dns_rc=$?
        if ((dns_rc != 0)); then
            end_subfunc "DNS collection incomplete (exit ${dns_rc})" "${FUNCNAME[0]}" "FAIL"
            return "$dns_rc"
        fi
        if [[ "${DRY_RUN:-false}" == "true" ]]; then
            end_subfunc "DNS collection (dry-run)" "${FUNCNAME[0]}"
            return 0
        fi

        # These candidates belong to this run, not to a previous/partial scan.
        if ! { : >.tmp/subdomains_dns.txt && : >.tmp/subdomains_dns_resolved.txt; }; then
            end_subfunc "Failed to reset DNS candidate files" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi
        if [[ -s "subdomains/subdomains_dnsregs.json" ]]; then
            # Extract various DNS records and process them
            jq -r --arg domain "$domain" '.. | strings | select(test("\\." + $domain + "$"))' <"subdomains/subdomains_dnsregs.json" \
                | grep -E '^([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}$' \
                | sort -u | anew -q .tmp/subdomains_dns.txt || true

            # Reverse-DNS pivots are slow on large targets: DEEP only
            if [[ "${DEEP:-false}" == true ]]; then
                jq -r '.. | strings | select(test("^(\\d{1,3}\\.){3}\\d{1,3}$|^[0-9a-fA-F:]+$"))' <"subdomains/subdomains_dnsregs.json" \
                    | sort -u | run_command hakip2host | awk '{print $3}' | unfurl -u domains \
                    | sed -e 's/^\*\.//' -e 's/\.$//' -e '/\./!d' | grep -E "$DOMAIN_MATCH_REGEX" \
                    | grep -E '^([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}$' | sort -u \
                    | anew -q .tmp/subdomains_dns.txt || true
            fi

            # Extra reverse-IP pivots via ip.thc.org (DEEP only: one HTTP request
            # per IP; capped and parallel so it cannot stall the run)
            if [[ "${DEEP:-false}" == true ]]; then
                print_notice RUN "sub_dns" "reverse-IP pivots (ip.thc.org)"
                jq -r '.. | strings | select(test("^(\\d{1,3}\\.){3}\\d{1,3}$"))' <"subdomains/subdomains_dnsregs.json" \
                    | sort -u | head -n "${REVERSE_IP_MAX:-100}" \
                    | xargs -r -P "${REVERSE_IP_THREADS:-8}" -I{} curl -s --max-time 10 "https://ip.thc.org/{}" 2>>"$LOGFILE" \
                    | grep -E "$DOMAIN_MATCH_REGEX" \
                    | grep -E '^([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}$' \
                    | sort -u \
                    | anew -q .tmp/subdomains_dns.txt || true
            fi

            jq -r 'select(.host) |"\(.host) - \((.a // [])[])", "\(.host) - \((.aaaa // [])[])"' <"subdomains/subdomains_dnsregs.json" \
                | grep -E ' - [0-9a-fA-F:.]+$' | sort -u | anew -q "subdomains/subdomains_ips.txt" || true
        fi

        if [[ -s ".tmp/subdomains_dns.txt" ]]; then
            _resolve_domains .tmp/subdomains_dns.txt .tmp/subdomains_dns_resolved.txt
        fi

        if [[ -s "subdomains/subdomains_ips.txt" ]]; then
            cut -d ' ' -f3 subdomains/subdomains_ips.txt \
                | grep -aEiv "^(127|10|169\.254|172\.1[6-9]|172\.2[0-9]|172\.3[0-1]|192\.168)\." \
                | grep -oE "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" | sort -u | anew -q .tmp/ips.txt
        else
            _print_msg WARN "No DNS IP pairs found in sub_dns; skipping IP enrichment."
            log_note "No DNS IP pairs found in sub_dns; skipping IP enrichment." "${FUNCNAME[0]}" "${LINENO}"
        fi

        if [[ $INSCOPE == true ]]; then
            if ! check_inscope .tmp/subdomains_dns_resolved.txt 2>>"$LOGFILE" >/dev/null; then
                print_warnf "check_inscope command failed."
            fi
        fi

        if [[ -s ".tmp/subdomains_dns_resolved.txt" ]]; then
            NUMOFLINES=$(grep -E "$DOMAIN_MATCH_REGEX" .tmp/subdomains_dns_resolved.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\-\.]+\.)+[a-zA-Z]{1,}$' \
                | anew subdomains/subdomains.txt | sed '/^$/d' | wc -l | tr -d ' ' || true)
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
        else
            NUMOFLINES=0
            _print_msg WARN "No DNS-resolved subdomains produced by sub_dns; continuing."
            log_note "No DNS-resolved subdomains produced by sub_dns; continuing." "${FUNCNAME[0]}" "${LINENO}"
        fi

        end_subfunc "${NUMOFLINES} new subs (dns resolution)" "${FUNCNAME[0]}"
    else
        skip_notification "processed"
    fi
}

function sub_brute() {
    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ $SUBBRUTE == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Bruteforce Subdomain Enumeration"
        print_notice RUN "sub_brute" "bruteforcing subdomains"

        if ! ensure_dirs .tmp subdomains; then
            end_subfunc "Failed to create brute output directories" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi

        local wordlist="$subs_wordlist"
        [[ "${DEEP:-false}" == true ]] && wordlist="$subs_wordlist_big"

        # Dry runs must not consume prior candidates or replace saved results.
        if [[ "${DRY_RUN:-false}" == "true" ]]; then
            log_note "sub_brute dry-run wordlist=${wordlist}" "${FUNCNAME[0]}" "${LINENO}"
            end_subfunc "DNS bruteforce (dry-run)" "${FUNCNAME[0]}"
            return 0
        fi

        # Both files are per-run scratch data, not a cache of prior candidates.
        if ! { : >.tmp/subs_brute.txt && : >.tmp/subs_brute_valid.txt; }; then
            end_subfunc "Failed to reset brute candidate files" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi
        if [[ ! -s "$wordlist" || ! -r "$wordlist" ]]; then
            _print_msg WARN "Brute wordlist missing, empty, or unreadable: $wordlist"
            if [[ "${DEEP:-false}" == true ]]; then
                end_subfunc "Deep brute force requires the configured big wordlist" "${FUNCNAME[0]}" "FAIL"
                return 1
            fi
            end_subfunc "0 new subs (bruteforce - missing wordlist)" "${FUNCNAME[0]}" "SKIP_NOINPUT"
            return 0
        fi

        log_note "sub_brute wordlist=${wordlist} entries=$(wc -l <"$wordlist" 2>/dev/null | tr -d ' ')" "${FUNCNAME[0]}" "${LINENO}"
        local brute_rc=0
        _bruteforce_domains "$wordlist" "$domain" .tmp/subs_brute.txt || brute_rc=$?
        if ((brute_rc != 0)); then
            _print_msg WARN "Bruteforce failed (exit ${brute_rc}, wordlist: $wordlist) - see ${LOGFILE}"
            end_subfunc "DNS bruteforce incomplete (exit ${brute_rc})" "${FUNCNAME[0]}" "FAIL"
            return "$brute_rc"
        fi

        # dnsx filters wildcard responses and puredns validates its results;
        # do not issue a second DNS pass over already validated brute output.
        if ! cp -- .tmp/subs_brute.txt .tmp/subs_brute_valid.txt; then
            end_subfunc "Failed to prepare validated brute results" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi

        if [[ $INSCOPE == true ]] && [[ -s ".tmp/subs_brute_valid.txt" ]]; then
            if ! check_inscope .tmp/subs_brute_valid.txt 2>>"$LOGFILE" >/dev/null; then
                print_warnf "check_inscope command failed."
                end_subfunc "Failed to filter brute results to scope" "${FUNCNAME[0]}" "FAIL"
                return 1
            fi
        fi

        local brute_candidate_count=0
        local brute_matched_count=0
        if [[ -s ".tmp/subs_brute_valid.txt" ]]; then
            brute_candidate_count=$(wc -l <.tmp/subs_brute_valid.txt 2>/dev/null | tr -d ' ')
            brute_matched_count=$(grep -E "$DOMAIN_MATCH_REGEX" .tmp/subs_brute_valid.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\.\-]+\.)+[a-zA-Z]{1,}$' \
                | sed '/^$/d' | wc -l | tr -d ' ' || true)
            NUMOFLINES=$(grep -E "$DOMAIN_MATCH_REGEX" .tmp/subs_brute_valid.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\.\-]+\.)+[a-zA-Z]{1,}$' \
                | sed 's/^\*\.//' | anew subdomains/subdomains.txt | sed '/^$/d' | wc -l | tr -d ' ' || true)
            [[ "$brute_matched_count" =~ ^[0-9]+$ ]] || brute_matched_count=0
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
        else
            NUMOFLINES=0
            _print_msg WARN "No candidate subdomains produced by sub_brute; continuing."
        fi
        log_note "sub_brute counts: candidates=${brute_candidate_count:-0} matched=${brute_matched_count:-0} added=${NUMOFLINES:-0}" "${FUNCNAME[0]}" "${LINENO}"

        end_subfunc "${NUMOFLINES} new subs (bruteforce)" "${FUNCNAME[0]}"

    else
        if [[ $SUBBRUTE == false ]]; then
            skip_notification "disabled"
        else
            skip_notification "processed"
        fi
    fi

}

function sub_ns_delegation() {
    if [[ "${DEEP:-false}" != "true" ]] || ! _method_selected "${FUNCNAME[0]}"; then
        skip_notification "mode"
        return 0
    fi

    ensure_dirs .tmp subdomains

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ ${NS_DELEGATION:-true} == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: NS Delegation Zone Transfer Check"

        # Publish this run's result even when no delegated zones are found.
        # Reset before early exits so prior runs never supply a stale count.
        if [[ "${DRY_RUN:-false}" != "true" ]] && ! : >subdomains/ns_delegated_zones.txt; then
            _print_msg WARN "Failed to reset NS delegated-zone output."
            end_subfunc "Failed to reset NS delegated-zone output" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi

        if [[ ! -s "subdomains/subdomains.txt" ]]; then
            _print_msg WARN "No subdomains available for NS delegation check; skipping."
            end_subfunc "0 new subs (ns delegation)" "${FUNCNAME[0]}" "SKIP"
            return
        fi

        # Check NS records for each known subdomain
        print_notice RUN "sub_ns_delegation" "checking NS delegation"
        : >.tmp/ns_delegation_raw.txt
        _enrich_input subdomains/subdomains.txt | _run_timed_command "${NS_ENUM_TIMEOUT:-5m}" dnsx -ns -resp -silent -retry 2 \
            -t "${DNSX_THREADS:-100}" -rl "${DNSX_RATE_LIMIT:-500}" \
            -r "$resolvers_trusted" >.tmp/ns_delegation_raw.txt 2>>"$LOGFILE" || true

        if [[ ! -s ".tmp/ns_delegation_raw.txt" ]]; then
            end_subfunc "0 new subs (ns delegation - no NS records)" "${FUNCNAME[0]}" "SKIP"
            return
        fi

        # Parse delegated zones and attempt AXFR on each (bounded: per-dig
        # timeout and a cap on total attempts so a dead NS cannot stall the run)
        : >.tmp/ns_delegated_zones.txt
        : >.tmp/ns_axfr_results.txt
        local axfr_attempts=0
        local max_axfr_attempts="${NS_AXFR_MAX:-50}"

        while IFS= read -r line; do
            local sub ns_raw
            sub=$(echo "$line" | awk '{print $1}')
            # Skip the base domain itself
            [[ "$sub" == "$domain" ]] && continue
            ns_raw=$(echo "$line" | grep -aoE '[a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+' | tail -n +2)
            if [[ -n "$ns_raw" ]]; then
                echo "$sub" >> .tmp/ns_delegated_zones.txt
                while IFS= read -r ns; do
                    [[ -z "$ns" ]] && continue
                    (( axfr_attempts++ )) || true
                    (( axfr_attempts > max_axfr_attempts )) && break
                    dig +time=3 +tries=1 axfr "$sub" @"$ns" +short 2>>"$LOGFILE" \
                        | awk '{print $1}' \
                        | sed -e 's/\.$//' -e '/^$/d' \
                        >> .tmp/ns_axfr_results.txt || true
                done <<< "$ns_raw"
                (( axfr_attempts > max_axfr_attempts )) && break
            fi
        done < .tmp/ns_delegation_raw.txt

        if [[ -s ".tmp/ns_delegated_zones.txt" ]]; then
            if ! sort -u .tmp/ns_delegated_zones.txt -o subdomains/ns_delegated_zones.txt; then
                _print_msg WARN "Failed to write NS delegated-zone output."
                end_subfunc "Failed to write NS delegated-zone output" "${FUNCNAME[0]}" "FAIL"
                return 1
            fi
        fi

        NUMOFLINES=0
        if [[ -s ".tmp/ns_axfr_results.txt" ]]; then
            grep -E '^([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}$' .tmp/ns_axfr_results.txt \
                | grep -E "$DOMAIN_MATCH_REGEX" \
                | sort -u >.tmp/ns_axfr_inscope.txt 2>/dev/null || true

            if [[ $INSCOPE == true ]] && [[ -s ".tmp/ns_axfr_inscope.txt" ]]; then
                if ! check_inscope .tmp/ns_axfr_inscope.txt 2>>"$LOGFILE" >/dev/null; then
                    print_warnf "check_inscope command failed."
                fi
            fi

            if [[ -s ".tmp/ns_axfr_inscope.txt" ]]; then
                NUMOFLINES=$(anew subdomains/subdomains.txt <.tmp/ns_axfr_inscope.txt | sed '/^$/d' | wc -l | tr -d ' ' || true)
                [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
            fi
        fi

        local delegated_count
        delegated_count=$(wc -l <subdomains/ns_delegated_zones.txt 2>/dev/null | tr -d ' ')
        end_subfunc "${NUMOFLINES} new subs (ns delegation, ${delegated_count:-0} delegated zones)" "${FUNCNAME[0]}"
    else
        if [[ ${NS_DELEGATION:-true} == false ]]; then
            skip_notification "disabled"
        else
            skip_notification "processed"
        fi
    fi
}

_select_permutations_wordlist() {
    local source_file="$1"
    local full_list="${WORDLISTS_DIR}/permutations_list.txt"
    local short_list="${WORDLISTS_DIR}/permutations_list_short.txt"
    local mode="${PERMUTATIONS_WORDLIST_MODE:-auto}"
    local threshold="${PERMUTATIONS_SHORT_THRESHOLD:-100}"

    case "$mode" in
        full)  printf '%s\n' "$full_list" ;;
        short) printf '%s\n' "$short_list" ;;
        auto)
            if [[ "${DEEP:-false}" == true ]]; then
                printf '%s\n' "$full_list"
                return
            fi
            local count=0
            [[ -s "$source_file" ]] && count=$(wc -l < "$source_file" | tr -d ' ')
            if (( count <= threshold )); then
                printf '%s\n' "$full_list"
            else
                printf '%s\n' "$short_list"
            fi
            ;;
        *) printf '%s\n' "$full_list" ;;
    esac
}

_run_permutation_engine() {
    local source_file="$1"
    local wordlist
    wordlist=$(_select_permutations_wordlist "$source_file")
    run_command gotator -sub "$source_file" -perm "$wordlist" $GOTATOR_FLAGS -silent 2>>"$LOGFILE"
}

_generate_permutation_candidates() {
    local source_file="$1"
    local output_file="$2"
    : >"$output_file"
    [[ -s "$source_file" ]] || return 0

    # Bound the DNS work: resolving tens of millions of candidates costs hours
    # for a handful of new subdomains. Cap the candidate count first, then the
    # byte limit for callers that deliberately set an unlimited count.
    local max_candidates="${PERMUTATIONS_MAX_CANDIDATES:-500000}"
    [[ "$max_candidates" =~ ^[0-9]+$ ]] || max_candidates=500000

    if (( max_candidates > 0 )); then
        # gotator gets SIGPIPE when the cap is reached; that is expected and
        # must not surface as an error-trap entry.
        (
            trap - ERR
            _run_permutation_engine "$source_file" | sed '/^\s*$/d' \
                | head -n "$((max_candidates + 1))"
        ) >"$output_file" || true
        local generated
        generated=$(wc -l <"$output_file" 2>/dev/null | tr -d ' ')
        [[ "$generated" =~ ^[0-9]+$ ]] || generated=0
        if (( generated > max_candidates )); then
            head -n "$max_candidates" "$output_file" >"${output_file}.capped"
            cat "${output_file}.capped" >"$output_file"
            rm -f -- "${output_file}.capped"
            _print_msg WARN "Permutation candidates capped at ${max_candidates}; raise PERMUTATIONS_MAX_CANDIDATES for full coverage."
        fi
    else
        (
            trap - ERR
            _run_permutation_engine "$source_file" | sed '/^\s*$/d' | head -c "$PERMUTATIONS_LIMIT"
        ) >"$output_file" || true
    fi
}

# Deterministically sample a bounded hostname list for the O(n^2) engines
# (regulator and AI permutations). A fixed seed keeps reruns comparable.
# Usage: _limit_permutation_input <source_file> <output_file> [max_subs]
_limit_permutation_input() {
    local source_file="$1"
    local output_file="$2"
    local max_subs="${3:-1000}"
    [[ "$max_subs" =~ ^[0-9]+$ ]] || max_subs=1000
    local count=0
    [[ -s "$source_file" ]] && count=$(wc -l <"$source_file" 2>/dev/null | tr -d ' ')
    [[ "$count" =~ ^[0-9]+$ ]] || count=0
    if (( max_subs > 0 && count > max_subs )); then
        awk 'BEGIN{srand(42)} {print rand() "\t" $0}' "$source_file" 2>>"$LOGFILE" \
            | sort -n | head -n "$max_subs" | cut -f2- >"$output_file" || return 1
        _print_msg WARN "Permutation input capped at ${max_subs} of ${count} subdomains (raise PERMUTATION_INPUT_MAX_SUBS for more)."
    else
        cat "$source_file" >"$output_file" || return 1
    fi
    return 0
}

# Return 0 when the target is small enough for expensive permutations
# (same limits sub_permut uses; DEEP bypasses them)
_permutations_allowed() {
    [[ "${DEEP:-false}" == true ]] && return 0
    local subdomain_count=0 subs_no_resolved_count=0
    [[ -s "subdomains/subdomains.txt" ]] && subdomain_count=$(wc -l <subdomains/subdomains.txt 2>/dev/null | tr -d ' ')
    [[ -s ".tmp/subs_no_resolved.txt" ]] && subs_no_resolved_count=$(wc -l <.tmp/subs_no_resolved.txt 2>/dev/null | tr -d ' ')
    [[ "$subdomain_count" =~ ^[0-9]+$ ]] || subdomain_count=0
    [[ "$subs_no_resolved_count" =~ ^[0-9]+$ ]] || subs_no_resolved_count=0
    (( subdomain_count <= ${DEEP_LIMIT:-500} )) && return 0
    (( subs_no_resolved_count <= ${DEEP_LIMIT2:-1500} )) && return 0
    return 1
}

function sub_permut() {
    if [[ "${DEEP:-false}" != "true" ]] || ! _method_selected "${FUNCNAME[0]}"; then
        skip_notification "mode"
        return 0
    fi

    ensure_dirs .tmp subdomains

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ $SUBPERMUTE == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Permutations Subdomain Enumeration"
        print_notice RUN "sub_permut" "generating permutations"

        # Determine the number of subdomains safely (avoid noisy stderr on dry-run)
        local subdomain_count subs_no_resolved_count
        subdomain_count=0
        subs_no_resolved_count=0
        [[ -s "subdomains/subdomains.txt" ]] && subdomain_count=$(wc -l <subdomains/subdomains.txt 2>/dev/null || echo 0)
        [[ -s ".tmp/subs_no_resolved.txt" ]] && subs_no_resolved_count=$(wc -l <.tmp/subs_no_resolved.txt 2>/dev/null || echo 0)

        if [[ "$subdomain_count" -eq 0 && "$subs_no_resolved_count" -eq 0 ]]; then
            _print_msg WARN "No candidate subdomains available for permutations; skipping."
            end_subfunc "0 new subs (permutations)" "${FUNCNAME[0]}" "SKIP"
            return 0
        fi

        if [[ $DEEP == true ]] || [[ $subdomain_count -le $DEEP_LIMIT ]]; then

            _generate_permutation_candidates "subdomains/subdomains.txt" ".tmp/gotator1.txt"

        elif [[ "$subs_no_resolved_count" -le $DEEP_LIMIT2 ]]; then

            _generate_permutation_candidates ".tmp/subs_no_resolved.txt" ".tmp/gotator1.txt"

        else
            end_subfunc "Skipping Permutations: Too Many Subdomains" "${FUNCNAME[0]}"
            return 0
        fi

        if [[ -s ".tmp/gotator1.txt" ]]; then
            _resolve_domains .tmp/gotator1.txt .tmp/permute1.txt
        fi

        _generate_permutation_candidates ".tmp/permute1.txt" ".tmp/gotator2.txt"

        if [[ -s ".tmp/gotator2.txt" ]]; then
            _resolve_domains .tmp/gotator2.txt .tmp/permute2.txt
        fi

        if [[ -s ".tmp/permute1.txt" ]] || [[ -s ".tmp/permute2.txt" ]]; then
            cat .tmp/permute1.txt .tmp/permute2.txt 2>>"$LOGFILE" | anew -q .tmp/permute_subs.txt

            # Remove out-of-scope domains if applicable
            if [[ -s $outOfScope_file ]]; then
                if ! deleteOutScoped "$outOfScope_file" .tmp/permute_subs.txt; then
                    print_warnf "deleteOutScoped command failed."
                fi
            fi

            if [[ $INSCOPE == true ]]; then
                if ! check_inscope .tmp/permute_subs.txt 2>>"$LOGFILE" >/dev/null; then
                    print_warnf "check_inscope command failed."
                fi
            fi

            NUMOFLINES=$(grep -E "$DOMAIN_MATCH_REGEX" .tmp/permute_subs.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\.\-]+\.)+[a-zA-Z]{1,}$' \
                | anew subdomains/subdomains.txt | sed '/^$/d' | wc -l | tr -d ' ' || true)
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
        else
            NUMOFLINES=0
        fi

        end_subfunc "${NUMOFLINES} new subs (permutations)" "${FUNCNAME[0]}"

    else
        if [[ $SUBPERMUTE == false ]]; then
            skip_notification "disabled"
        else
            skip_notification "processed"
        fi
    fi

}

function sub_regex_permut() {
    if [[ "${DEEP:-false}" != "true" ]] || ! _method_selected "${FUNCNAME[0]}"; then
        skip_notification "mode"
        return 0
    fi

    if ! mkdir -p .tmp subdomains; then
        print_warnf "Failed to create directories."
        return 1
    fi

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ $SUBREGEXPERMUTE == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Permutations by regex analysis"

        if [[ ! -x "${tools}/regulator/venv/bin/python3" ]] || [[ ! -f "${tools}/regulator/main.py" ]]; then
            _print_msg WARN "regulator not installed (${tools}/regulator); skipping regex permutations."
            end_subfunc "0 new subs (permutations by regex)" "${FUNCNAME[0]}" "SKIP"
            return 0
        fi

        if ! _permutations_allowed; then
            end_subfunc "Skipping regex permutations: Too Many Subdomains" "${FUNCNAME[0]}"
            return 0
        fi

        # regulator is single-threaded and roughly quadratic: a few thousand
        # hosts can keep it busy for hours and several GB of RAM. Bound both the
        # input size and the wall time, then continue with the rest of the scan.
        local reg_input=".tmp/regulator_input.txt"
        local reg_timeout="${REGULATOR_TIMEOUT:-5m}"
        if ! _limit_permutation_input "subdomains/subdomains.txt" "$reg_input" \
            "${PERMUTATION_INPUT_MAX_SUBS:-1000}"; then
            end_subfunc "Failed to prepare regulator input" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi
        if [[ ! -s "$reg_input" ]]; then
            end_subfunc "0 new subs (permutations by regex - no input)" "${FUNCNAME[0]}" "SKIP_NOINPUT"
            return 0
        fi

        rm -f ".tmp/${domain}.brute"
        local reg_rc=0
        # Run regulator in a subshell to avoid CWD pollution
        (
            cd "${tools}/regulator" || exit 1
            _run_timed_command "$reg_timeout" "${tools}/regulator/venv/bin/python3" main.py \
                -t "$domain" -f "${dir}/${reg_input}" -o "${dir}/.tmp/${domain}.brute" \
                2>>"$LOGFILE" >/dev/null
        ) || reg_rc=$?
        if (( reg_rc != 0 )); then
            # Never resolve/modify anything from a partial or failed run.
            rm -f ".tmp/${domain}.brute"
            if (( reg_rc == 124 )); then
                _print_msg WARN "Regex permutations capped at ${reg_timeout} (exit 124); continuing."
                end_subfunc "Regex permutations timed out after ${reg_timeout}" "${FUNCNAME[0]}" "SKIP"
                return 0
            fi
            _print_msg WARN "regulator failed (exit ${reg_rc}); continuing."
            end_subfunc "Regex permutations failed (exit ${reg_rc})" "${FUNCNAME[0]}" "FAIL"
            return "$reg_rc"
        fi

        # Resolve the generated domains
        if [[ -s ".tmp/${domain}.brute" ]]; then
            _resolve_domains ".tmp/${domain}.brute" .tmp/regulator.txt
        fi

        if [[ -s ".tmp/regulator.txt" ]]; then
            if [[ -s $outOfScope_file ]]; then
                if ! deleteOutScoped "$outOfScope_file" .tmp/regulator.txt; then
                    print_warnf "deleteOutScoped command failed."
                fi
            fi

            if [[ $INSCOPE == true ]]; then
                if ! check_inscope .tmp/regulator.txt 2>>"$LOGFILE" >/dev/null; then
                    print_warnf "check_inscope command failed."
                fi
            fi

            NUMOFLINES=$(grep -E "$DOMAIN_MATCH_REGEX" .tmp/regulator.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\.\-]+\.)+[a-zA-Z]{1,}$' \
                | anew subdomains/subdomains.txt \
                | sed '/^$/d' \
                | wc -l | tr -d ' ' || true)
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
        else
            NUMOFLINES=0
        fi

        end_subfunc "${NUMOFLINES} new subs (permutations by regex)" "${FUNCNAME[0]}"

    else
        if [[ $SUBREGEXPERMUTE == false ]]; then
            skip_notification "disabled"
        else
            skip_notification "processed"
        fi
    fi

}

function sub_ia_permut() {
    if [[ "${DEEP:-false}" != "true" ]] || ! _method_selected "${FUNCNAME[0]}"; then
        skip_notification "mode"
        return 0
    fi

    if ! mkdir -p .tmp subdomains; then
        print_warnf "Failed to create directories."
        return 1
    fi

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ $SUBIAPERMUTE == true ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Permutations by AI analysis"

        if [[ ! -s "subdomains/subdomains.txt" ]]; then
            NUMOFLINES=0
            log_note "sub_ia_permut skipped: reason=no_seed_subdomains" "${FUNCNAME[0]}" "${LINENO}"
            end_subfunc "0 new subs (permutations by IA)" "${FUNCNAME[0]}" "SKIP"
            return 0
        fi

        if ! command -v subwiz &>/dev/null; then
            _print_msg WARN "subwiz not installed, skipping AI permutations."
            end_subfunc "0 new subs (permutations by IA)" "${FUNCNAME[0]}" "SKIP"
            return 0
        fi

        if ! _permutations_allowed; then
            end_subfunc "Skipping AI permutations: Too Many Subdomains" "${FUNCNAME[0]}"
            return 0
        fi

        # The AI service is network-bound and scales with input size: cap the
        # sample and enforce a wall-time budget so it cannot stall the run.
        local ia_input=".tmp/subwiz_input.txt"
        if ! _limit_permutation_input "subdomains/subdomains.txt" "$ia_input" \
            "${PERMUTATION_INPUT_MAX_SUBS:-1000}"; then
            end_subfunc "Failed to prepare AI permutation input" "${FUNCNAME[0]}" "FAIL"
            return 1
        fi
        if [[ ! -s "$ia_input" ]]; then
            end_subfunc "0 new subs (permutations by IA - no input)" "${FUNCNAME[0]}" "SKIP_NOINPUT"
            return 0
        fi

        : >.tmp/subwiz.txt
        : >.tmp/subwiz_resolved.txt
        local ia_rc=0
        _run_timed_command "${SUBWIZ_TIMEOUT:-5m}" subwiz -i "$ia_input" --no-resolve -o .tmp/subwiz.txt \
            2>>"$LOGFILE" >/dev/null || ia_rc=$?
        if (( ia_rc != 0 )); then
            : >.tmp/subwiz.txt
            if (( ia_rc == 124 )); then
                _print_msg WARN "AI permutations capped at ${SUBWIZ_TIMEOUT:-5m} (exit 124); continuing."
                end_subfunc "AI permutations timed out after ${SUBWIZ_TIMEOUT:-5m}" "${FUNCNAME[0]}" "SKIP"
                return 0
            fi
            _print_msg WARN "subwiz failed (exit ${ia_rc}); continuing."
            end_subfunc "AI permutations failed (exit ${ia_rc})" "${FUNCNAME[0]}" "FAIL"
            return "$ia_rc"
        fi

        # Resolve the generated domains
        if [[ -s ".tmp/subwiz.txt" ]]; then
            _resolve_domains .tmp/subwiz.txt .tmp/subwiz_resolved.txt
        fi

        if [[ -s ".tmp/subwiz_resolved.txt" ]]; then
            if [[ -s $outOfScope_file ]]; then
                if ! deleteOutScoped "$outOfScope_file" .tmp/subwiz_resolved.txt; then
                    print_warnf "deleteOutScoped command failed."
                fi
            fi

            if [[ $INSCOPE == true ]]; then
                if ! check_inscope .tmp/subwiz_resolved.txt 2>>"$LOGFILE" >/dev/null; then
                    print_warnf "check_inscope command failed."
                fi
            fi

            NUMOFLINES=$(grep -E "$DOMAIN_MATCH_REGEX" .tmp/subwiz_resolved.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\.\-]+\.)+[a-zA-Z]{1,}$' \
                | anew subdomains/subdomains.txt \
                | sed '/^$/d' \
                | wc -l | tr -d ' ' || true)
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
        else
            NUMOFLINES=0
        fi

        end_subfunc "${NUMOFLINES} new subs (permutations by IA)" "${FUNCNAME[0]}"

    else
        if [[ $SUBIAPERMUTE == false ]]; then
            skip_notification "disabled"
        else
            skip_notification "processed"
        fi
    fi

}

function sub_recursive_passive() {

    if ! mkdir -p .tmp subdomains; then
        print_warnf "Failed to create directories."
        return 1
    fi

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ $SUB_RECURSIVE_PASSIVE == true ]] && [[ -s "subdomains/subdomains.txt" ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Subdomains recursive search passive"

        if [[ -s "subdomains/subdomains.txt" ]]; then
            run_command dsieve -if subdomains/subdomains.txt -f 3 -top "$DEEP_RECURSIVE_PASSIVE" >.tmp/subdomains_recurs_top.txt
        fi

        if [[ -s ".tmp/subdomains_recurs_top.txt" ]]; then
            run_command subfinder -all -dL .tmp/subdomains_recurs_top.txt -max-time "${SUBFINDER_ENUM_TIMEOUT}" \
                -silent -o .tmp/passive_recursive_tmp.txt 2>>"$LOGFILE"
        else
            return 1
        fi

        if [[ -s ".tmp/passive_recursive_tmp.txt" ]]; then
            cat .tmp/passive_recursive_tmp.txt | anew -q .tmp/passive_recursive.txt
        fi

        if [[ -s ".tmp/passive_recursive.txt" ]]; then
            _resolve_domains .tmp/passive_recursive.txt .tmp/passive_recurs_tmp.txt
        fi

        if [[ $INSCOPE == true ]]; then
            if ! check_inscope .tmp/passive_recurs_tmp.txt 2>>"$LOGFILE" >/dev/null; then
                print_warnf "check_inscope command failed."
            fi
        fi

        if [[ -s ".tmp/passive_recurs_tmp.txt" ]]; then
            NUMOFLINES=$(grep -E "$DOMAIN_MATCH_REGEX" .tmp/passive_recurs_tmp.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\.\-]+\.)+[a-zA-Z]{1,}$' \
                | sed '/^$/d' \
                | anew subdomains/subdomains.txt \
                | wc -l | tr -d ' ' || true)
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
        else
            NUMOFLINES=0
        fi

        end_subfunc "${NUMOFLINES} new subs (recursive)" "${FUNCNAME[0]}"

    else
        if [[ $SUB_RECURSIVE_PASSIVE == false ]]; then
            skip_notification "disabled"
        elif [[ ! -s "subdomains/subdomains.txt" ]]; then
            skip_notification "noinput"
        else
            skip_notification "processed"
        fi
    fi

}

function sub_recursive_brute() {
    if ! mkdir -p .tmp subdomains; then
        print_warnf "Failed to create directories."
        return 1
    fi

    if { [[ ! -f "$called_fn_dir/.${FUNCNAME[0]}" ]] || [[ $DIFF == true ]]; } && [[ $SUB_RECURSIVE_BRUTE == true ]] && [[ -s "subdomains/subdomains.txt" ]]; then
        start_subfunc "${FUNCNAME[0]}" "Running: Subdomains recursive search active"

        subdomain_count=$(wc -l <subdomains/subdomains.txt)
        if [[ "${DEEP:-false}" == true ]] || [[ $subdomain_count -le $DEEP_LIMIT ]]; then
            # Recursive brute runs once per top parent, so the huge wordlist
            # here means millions of lookups per parent. Keep the fast list
            # unless the user explicitly opts in.
            local wordlist="$subs_wordlist"
            if [[ "${DEEP:-false}" == true && "${RECURSIVE_BRUTE_USE_BIG:-false}" == true ]]; then
                wordlist="$subs_wordlist_big"
            fi
            if [[ ! -s "$wordlist" || ! -r "$wordlist" ]]; then
                end_subfunc "Recursive brute-force wordlist missing or unreadable: ${wordlist}" "${FUNCNAME[0]}" "FAIL"
                return 1
            fi
            if [[ ! -s ".tmp/subdomains_recurs_top.txt" ]]; then
                run_command dsieve -if subdomains/subdomains.txt -f 3 -top "$DEEP_RECURSIVE_PASSIVE" >.tmp/subdomains_recurs_top.txt
            fi

            for subdomain_top in $(cat .tmp/subdomains_recurs_top.txt); do
                : > .tmp/brute_recursive_result_part.txt
                _bruteforce_domains "$wordlist" "$subdomain_top" .tmp/brute_recursive_result_part.txt
                if [[ -s .tmp/brute_recursive_result_part.txt ]]; then
                    cat .tmp/brute_recursive_result_part.txt | anew -q .tmp/brute_recursive.txt
                fi
            done

            # Generate permutations
            _generate_permutation_candidates ".tmp/brute_recursive.txt" ".tmp/gotator1_recursive.txt"

            # Resolve permutations
            if [[ -s ".tmp/gotator1_recursive.txt" ]]; then
                _resolve_domains .tmp/gotator1_recursive.txt .tmp/permute1_recursive.txt
            fi

            # Second round of permutations
            _generate_permutation_candidates ".tmp/permute1_recursive.txt" ".tmp/gotator2_recursive.txt"

            # Resolve second round of permutations
            if [[ -s ".tmp/gotator2_recursive.txt" ]]; then
                _resolve_domains .tmp/gotator2_recursive.txt .tmp/permute2_recursive.txt
            fi

            if [[ -s ".tmp/permute1_recursive.txt" ]] || [[ -s ".tmp/permute2_recursive.txt" ]]; then
                cat .tmp/permute1_recursive.txt .tmp/permute2_recursive.txt 2>>"$LOGFILE" | anew -q .tmp/permute_recursive.txt
            fi
        else
            end_subfunc "Skipping recursive search: Too many subdomains" "${FUNCNAME[0]}"
            return 0
        fi

        # Check inscope if applicable
        if [[ $INSCOPE == true ]]; then
            if [[ -s ".tmp/permute_recursive.txt" ]]; then
                if ! check_inscope .tmp/permute_recursive.txt 2>>"$LOGFILE" >/dev/null; then
                    print_warnf "check_inscope command failed on permute_recursive.txt."
                fi
            fi
            if [[ -s ".tmp/brute_recursive.txt" ]]; then
                if ! check_inscope .tmp/brute_recursive.txt 2>>"$LOGFILE" >/dev/null; then
                    print_warnf "check_inscope command failed on brute_recursive.txt."
                fi
            fi
        fi

        # Combine results for final validation
        if [[ -s ".tmp/permute_recursive.txt" ]] || [[ -s ".tmp/brute_recursive.txt" ]]; then
            if ! cat .tmp/permute_recursive.txt .tmp/brute_recursive.txt 2>>"$LOGFILE" | anew -q .tmp/brute_perm_recursive.txt; then
                print_warnf "Failed to combine final results."
                return 1
            fi
        fi

        if [[ -s ".tmp/brute_perm_recursive.txt" ]]; then
            _resolve_domains .tmp/brute_perm_recursive.txt .tmp/brute_perm_recursive_final.txt
        fi

        if [[ -s ".tmp/brute_perm_recursive_final.txt" ]]; then
            NUMOFLINES=$(grep -E "$DOMAIN_MATCH_REGEX" .tmp/brute_perm_recursive_final.txt 2>>"$LOGFILE" \
                | grep -E '^([a-zA-Z0-9\.\-]+\.)+[a-zA-Z]{1,}$' \
                | sed '/^$/d' \
                | anew subdomains/subdomains.txt \
                | wc -l | tr -d ' ' || true)
            [[ "$NUMOFLINES" =~ ^[0-9]+$ ]] || NUMOFLINES=0
        else
            NUMOFLINES=0
        fi

        end_subfunc "${NUMOFLINES} new subs (recursive active)" "${FUNCNAME[0]}"

    else
        if [[ $SUB_RECURSIVE_BRUTE == false ]]; then
            skip_notification "disabled"
        elif [[ ! -s "subdomains/subdomains.txt" ]]; then
            skip_notification "noinput"
        else
            skip_notification "processed"
        fi
    fi
}

