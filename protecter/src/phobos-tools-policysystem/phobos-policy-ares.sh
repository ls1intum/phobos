#!/bin/bash
# shellcheck shell=bash
# One Ares 2 security policy in, the same parsed state and specification files a policy cfg gives out.
#
# A component of phobos-common.sh, which sources this file after phobos-language-configuration.sh
# and is what every caller sources. It sets no shell option and sources nothing, so that sourcing
# the aggregate twice keeps doing exactly what it did before the split.
#
# The policy is read with read_yaml_subset and checked against the Ares 2 schema, version 1 or 2. The
# file system, network and timeout domains are mapped onto the internals a cfg line goes through,
# so every translated value meets the refusals a hand-written line meets; every element that would
# widen or narrow the sandbox without saying so is refused with the file and the line, and every
# element Phobos has no equivalent for is named in the one summary line each file gets. Nothing
# here knows a programming language: the base policies and the placeholders come from the
# programming language configuration the policy names. The schema is the one of Ares 2 2.3.0, at commit
# 39d480749bcf9dd3223cb1053186fc7617b71e04 (ls1intum/Ares2).
# PARSE_LOCATION and the PARSED_* results are set here and read by refuse_cfg and by
# phobos-policysystem.sh, never in this file, so SC2034 would fire on them by design.
# shellcheck disable=SC2034

# The record paths of the two mappings every other field of the schema sits in.
ARES_SUPERVISED=".regardingTheSupervisedCode"
ARES_ACCESSES=".regardingTheSupervisedCode.theFollowingResourceAccessesArePermitted"
# The keys each mapping of the schema has, and those of them it requires.
ARES_ROOT_KEYS="thisPolicyFileCompliesToThePolicyVersion regardingTheSupervisedCode"
# The keys with which a policy builds on others. Phobos does not read those, so it refuses the keys.
ARES_COMPOSITION_KEYS="basedOnTheFollowingPresets extendsThePolicyFile"
ARES_SUPERVISED_KEYS="theFollowingProgrammingLanguageConfigurationIsUsed theSupervisedCodeUsesTheFollowingPackage theMainClassInsideThisPackageIs theFollowingClassesAreTestClasses theFollowingTestBehaviorIsConfigured theFollowingResourceAccessesArePermitted"
ARES_SUPERVISED_REQUIRED="theFollowingProgrammingLanguageConfigurationIsUsed theFollowingClassesAreTestClasses theFollowingResourceAccessesArePermitted"
ARES_ACCESS_KEYS="regardingFileSystemInteractions regardingNetworkConnections regardingCommandExecutions regardingThreadCreations regardingPackageImports regardingTimeouts"
# The list of ports to wait on, which only version 2 has and which may be left out.
ARES_LISTENERS_KEY="regardingNetworkListeners"
ARES_FILE_KEYS="onThisPathAndAllPathsBelow readAllFiles overwriteAllFiles createAllFiles executeAllFiles deleteAllFiles"
ARES_NETWORK_KEYS="onTheHost onThePort openConnections sendData receiveData"
# A network entry of version 2, which is the grant itself and so has no flag.
ARES_CONNECTION_KEYS="onTheHost onThePort"
ARES_LISTENER_KEYS="listenOnThePort exposeOnThePort acceptConnectionsFrom"
ARES_LISTENER_REQUIRED="listenOnThePort"
ARES_COMMAND_KEYS="executeTheCommand withTheseArguments"
ARES_THREAD_KEYS="createTheFollowingNumberOfThreads ofThisClass"
ARES_PACKAGE_KEYS="importTheFollowingPackage"
ARES_TIMEOUT_KEYS="timeout"
# The test behaviour version 2 may configure, one field per line: its category, its name, what it
# holds, and whether the category requires it. "message" is text that may be empty, "texts" a list of text.
ARES_BEHAVIOUR_FIELDS="regardingTheStrictTimeoutForTheTestCases theStrictTimeoutIs text required
regardingTheStrictTimeoutForTheTestCases theGracePeriodIs text optional
regardingTheOutputOfTheTestCases theOutputIsMirrored bool optional
regardingTheOutputOfTheTestCases theMaximumNumberOfOutputCharactersIs int optional
regardingTheOutputOfTheTestCases theInputAndOutputAreManagedBy text optional
regardingTheOutputOfTheTestCases theCustomInputAndOutputManagerIs text optional
regardingTheFailureFeedbackForTheTestCases onlyPrivilegedExceptionsAreReported bool optional
regardingTheFailureFeedbackForTheTestCases theFailureMessageForOtherExceptionsIs message optional
regardingTheFailureFeedbackForTheTestCases theSecurityViolationFeedbackLevelIs text optional
regardingTheVisibilityAndScheduleOfTheTestCases theDeadlineIs text required
regardingTheVisibilityAndScheduleOfTheTestCases theDeadlineIsExtendedBy text optional
regardingTheVisibilityAndScheduleOfTheTestCases theHiddenTestsAreRunBefore text optional
regardingTheVisibilityAndScheduleOfTheTestCases testsNotListedHereAreHidden bool required
regardingTheVisibilityAndScheduleOfTheTestCases theFollowingTestsAreHidden texts optional
regardingTheVisibilityAndScheduleOfTheTestCases theFollowingTestsArePublic texts optional"
# The policy versions Phobos reads. Version 2 split the network rules into connections and listeners
# and brought the test behaviour.
ARES_POLICY_VERSION_ONE="1"
ARES_POLICY_VERSION_TWO="2"
# A programming language configuration's name, as Ares 2 writes one.
ARES_CONFIGURATION_PATTERN='^[ABCDEFGHIJKLMNOPQRSTUVWXYZ][ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_]*$'
# The largest port, and the most digits it has.
ARES_LARGEST_PORT=65535
ARES_PORT_DIGITS=5
# The smallest port that can be exposed, since the inbound filter may not bind a lower one.
ARES_SMALLEST_EXPOSED_PORT=1024
# What opens a placeholder in a value. The single quotes keep it from being expanded here.
# shellcheck disable=SC2016
ARES_PLACEHOLDER_OPEN='${'
# The placeholder Phobos determines itself, from --project-root or the tail flags.
ARES_PROJECT_ROOT_PLACEHOLDER="PROJECT_ROOT"
# A host name with a label of letters, digits and hyphens on either side of each dot, the
# letters listed rather than written as a range, which a locale could widen.
ARES_HOST_NAME_PATTERN='^[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789]([ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-]*[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789])?(\.[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789]([ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-]*[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789])?)*$'

# Reads the records read_yaml_subset wrote into the arrays of the caller: the type, the value and
# the line of every path, the keys of every mapping, and the number of items of every sequence.
# Takes the records file. Assumes it runs inside parse_ares_policy or ares_read_configuration_name,
# which declare ares_type, ares_value, ares_line, ares_keys and ares_count.
ares_load_records() {
  local records="$1"
  local line
  local path
  local type
  local value
  local parent
  while IFS=$'\t' read -r line path type value; do
    ares_type["$path"]="$type"
    ares_value["$path"]="$value"
    ares_line["$path"]="$line"
    if [[ "$type" == "seq" ]]; then
      ares_count["$path"]=0
    fi
    [[ "$path" != "." ]] || continue
    if [[ "$path" == *"]" ]]; then
      parent="${path%\[*}"
      ares_count["${parent:-.}"]=$(( ${ares_count["${parent:-.}"]:-0} + 1 ))
    else
      parent="${path%.*}"
      ares_keys["${parent:-.}"]+=" ${path##*.}"
    fi
  done < "$records"
}

# Prints a record path the way a message names it: below the resource accesses or the supervised
# code without the path of that mapping, and otherwise without the leading dot. Takes the path.
# Needs no environment.
ares_shown() {
  local path="$1"
  case "$path" in
    "${ARES_ACCESSES}."*) printf '%s' "${path#"${ARES_ACCESSES}."}" ;;
    "${ARES_SUPERVISED}."*) printf '%s' "${path#"${ARES_SUPERVISED}."}" ;;
    ".") printf 'the policy' ;;
    *) printf '%s' "${path#.}" ;;
  esac
}

# Prints the path of a mapping's key. Takes the mapping's path and the key. Needs no environment.
ares_child() {
  if [[ "$1" == "." ]]; then
    printf '.%s' "$2"
  else
    printf '%s.%s' "$1" "$2"
  fi
}

# Points PARSE_LOCATION at the line of a record, or, for a record that is absent, at the line of
# the nearest mapping or sequence above it that is present. Takes the path. Assumes it runs inside
# a reader that loaded the records and set ares_file.
ares_at() {
  local path="$1"
  while [[ -z "${ares_line["$path"]:-}" && "$path" != "." ]]; do
    if [[ "$path" == *"]" ]]; then
      path="${path%\[*}"
    else
      path="${path%.*}"
    fi
    path="${path:-.}"
  done
  PARSE_LOCATION="${ares_file@Q}, line ${ares_line["$path"]:-1}"
}

# Refuses a mapping that holds a key its place in the schema does not have, or lacks one it
# requires, as Ares refuses both. Takes the mapping's path, its keys and its required keys, each a
# space-separated list. Assumes it runs inside a reader that loaded the records and set
# ares_version, empty when the policy names none, and that it is called plainly, so that a refusal
# ends the run.
ares_check_keys() {
  local map="$1"
  local allowed=" $2 "
  local required="$3"
  local key
  local known="the keys ${2// /, }"
  [[ -n "$2" ]] || known="no keys"
  for key in ${ares_keys["$map"]:-}; do
    if [[ "$allowed" != *" ${key} "* ]]; then
      ares_at "$(ares_child "$map" "$key")"
      refuse_cfg "unknown key ${key@Q} in $(ares_shown "$map"); Ares 2${ares_version:+ policy version ${ares_version}} has ${known} here"
    fi
  done
  for key in $required; do
    if [[ -z "${ares_type["$(ares_child "$map" "$key")"]:-}" ]]; then
      ares_at "$map"
      refuse_cfg "$(ares_shown "$map") has no key ${key@Q}, which Ares 2 requires"
    fi
  done
}

# Prints what a record type is called in a message. Takes the type, or nothing for an absent
# record. Needs no environment.
ares_type_name() {
  case "$1" in
    map) printf 'a mapping' ;;
    seq) printf 'a list' ;;
    str) printf 'text' ;;
    int) printf 'a whole number' ;;
    bool) printf 'true or false' ;;
    null) printf 'null' ;;
    *) printf 'absent' ;;
  esac
}

# Refuses a record whose type is not the one its field needs. Takes the path and "map", "seq",
# "str", "int" or "bool". Assumes it runs inside a reader that loaded the records, and that it is
# called plainly, so that a refusal ends the run.
ares_check_type() {
  local path="$1"
  local want="$2"
  [[ "${ares_type["$path"]:-}" != "$want" ]] || return 0
  ares_at "$path"
  refuse_cfg "$(ares_shown "$path") must be $(ares_type_name "$want"), and it is $(ares_type_name "${ares_type["$path"]:-}")"
}

# Refuses a record that is not text, empty text, and, when the second argument is "no-placeholder",
# text that holds "${", which Phobos expands only in a file system path. Takes the path and an
# optional "no-placeholder". Assumes it runs inside a reader that loaded the records, and that it
# is called plainly, so that a refusal ends the run.
ares_check_text() {
  local path="$1"
  local placeholders="${2:-}"
  ares_check_type "$path" str
  ares_at "$path"
  if [[ -z "${ares_value["$path"]}" ]]; then
    refuse_cfg "$(ares_shown "$path") must not be empty"
  fi
  if [[ "$placeholders" == "no-placeholder" && "${ares_value["$path"]}" == *"$ARES_PLACEHOLDER_OPEN"* ]]; then
    refuse_cfg "$(ares_shown "$path") ${ares_value["$path"]@Q} holds a placeholder, and Phobos expands placeholders only in onThisPathAndAllPathsBelow"
  fi
}

# Sets ares_version to the version the policy names, or to nothing when it names none, and refuses
# every version but the two Phobos reads. Assumes it runs inside a reader that loaded the records,
# and that it is called plainly, so that a refusal ends the run.
ares_read_version() {
  local version=".thisPolicyFileCompliesToThePolicyVersion"
  ares_version="${ares_value["$version"]:-}"
  [[ -n "${ares_type["$version"]:-}" ]] || return 0
  if [[ "${ares_type["$version"]}" != "int" ]] || [[ "$ares_version" != "$ARES_POLICY_VERSION_ONE" && "$ares_version" != "$ARES_POLICY_VERSION_TWO" ]]; then
    ares_at "$version"
    refuse_cfg "thisPolicyFileCompliesToThePolicyVersion must be exactly ${ARES_POLICY_VERSION_ONE} or ${ARES_POLICY_VERSION_TWO}, the Ares 2 policy versions Phobos reads"
  fi
}

# Refuses a policy that builds on a preset or on a parent file, in either version, an empty list of
# presets included. Phobos reads only the file it is given, so it would hold the run to less than Ares
# permits. Assumes it runs inside a reader that loaded the records, and that it is called plainly, so
# that a refusal ends the run.
ares_refuse_composition() {
  local key
  for key in $ARES_COMPOSITION_KEYS; do
    [[ -n "${ares_type[".${key}"]:-}" ]] || continue
    ares_at ".${key}"
    refuse_cfg "${key} builds this policy on another one, and Phobos reads only the file it is given; remove the key and write what the other policy permits into this file"
  done
}

# Refuses a top level that is not a version 1 or 2 policy with a mapping of the supervised code, and a
# configuration name of another shape. Sets ares_version. Assumes it runs inside a reader that loaded
# the records, and that it is called plainly, so that a refusal ends the run.
ares_check_root() {
  local configuration="${ARES_SUPERVISED}.theFollowingProgrammingLanguageConfigurationIsUsed"
  if [[ "${ares_type["."]:-}" != "map" ]]; then
    ares_at "."
    refuse_cfg "an Ares 2 policy is a mapping at its top level"
  fi
  ares_read_version
  ares_refuse_composition
  ares_check_keys "." "$ARES_ROOT_KEYS" "$ARES_ROOT_KEYS"
  ares_check_type "$ARES_SUPERVISED" map
  ares_check_keys "$ARES_SUPERVISED" "$ARES_SUPERVISED_KEYS" "$ARES_SUPERVISED_REQUIRED"
  ares_check_type "$configuration" str
  if [[ ! "${ares_value["$configuration"]}" =~ $ARES_CONFIGURATION_PATTERN ]]; then
    ares_at "$configuration"
    refuse_cfg "${ares_value["$configuration"]@Q} is not the name of a programming language configuration, which is capital letters, digits and underscores, starting with a letter"
  fi
}

# Refuses a list that is not one, and an item of it that is not text or is empty. Takes the list's path
# and, optionally, "no-placeholder", which ares_check_text explains. Assumes it runs inside a reader
# that loaded the records, and that it is called plainly, so that a refusal ends the run.
ares_check_texts() {
  local list="$1"
  local index
  ares_check_type "$list" seq
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    ares_check_text "${list}[${index}]" "${2:-}"
  done
}

# Refuses a field of the test behaviour that does not hold what its line in ARES_BEHAVIOUR_FIELDS
# says. Takes the field's path and that word. Whether a date, a duration or a name means something is
# left to Ares, since Phobos grants nothing for it. Assumes it runs inside a reader that loaded the
# records, and that it is called plainly, so that a refusal ends the run.
ares_check_behaviour_field() {
  case "$2" in
    text) ares_check_text "$1" ;;
    texts) ares_check_texts "$1" ;;
    message) ares_check_type "$1" str ;;
    *) ares_check_type "$1" "$2" ;;
  esac
}

# Refuses a test behaviour that is not a mapping, one that is not empty in version 1, and in version 2
# a category or a field the schema does not have, a category without a field it requires, and a field
# of another type. An absent one is fine. Takes its path. Assumes it runs inside a reader that loaded
# the records and set ares_version, and that it is called plainly, so that a refusal ends the run.
ares_check_test_behaviour() {
  local behaviour="$1"
  local category
  local field
  local holds
  local need
  local -A allowed=()
  local -A required=()
  [[ -n "${ares_type["$behaviour"]:-}" ]] || return 0
  ares_check_type "$behaviour" map
  if [[ "$ares_version" == "$ARES_POLICY_VERSION_ONE" ]]; then
    ares_check_keys "$behaviour" "" ""
    return 0
  fi
  while read -r category field holds need; do
    allowed["$category"]+="${allowed["$category"]:+ }${field}"
    [[ "$need" != "required" ]] || required["$category"]+=" ${field}"
  done <<< "$ARES_BEHAVIOUR_FIELDS"
  ares_check_keys "$behaviour" "${!allowed[*]}" ""
  for category in ${ares_keys["$behaviour"]:-}; do
    ares_check_type "${behaviour}.${category}" map
    ares_check_keys "${behaviour}.${category}" "${allowed["$category"]}" "${required["$category"]:-}"
  done
  while read -r category field holds need; do
    [[ -n "${ares_type["${behaviour}.${category}.${field}"]:-}" ]] || continue
    ares_check_behaviour_field "${behaviour}.${category}.${field}" "$holds"
  done <<< "$ARES_BEHAVIOUR_FIELDS"
}

# Refuses the fields of the supervised code that grant nothing at the operating-system level when
# their structure is not the schema's: the package and the main class, absent, null or text; the
# test classes, a list of text; the test behaviour; and the resource accesses, a mapping of the six
# lists, to which version 2 adds the optional one of listeners. Their values are not checked against a
# language's naming rules, which Ares checks itself. Assumes it runs inside a reader that loaded the
# records and set ares_version, and that it is called plainly, so that a refusal ends the run.
ares_check_supervised_code() {
  local field
  local accesses="$ARES_ACCESS_KEYS"
  for field in theSupervisedCodeUsesTheFollowingPackage theMainClassInsideThisPackageIs; do
    field="${ARES_SUPERVISED}.${field}"
    if [[ -n "${ares_type["$field"]:-}" && "${ares_type["$field"]}" != "null" ]]; then
      ares_check_text "$field" no-placeholder
    fi
  done
  ares_check_texts "${ARES_SUPERVISED}.theFollowingClassesAreTestClasses" no-placeholder
  ares_check_test_behaviour "${ARES_SUPERVISED}.theFollowingTestBehaviorIsConfigured"
  ares_check_type "$ARES_ACCESSES" map
  [[ "$ares_version" == "$ARES_POLICY_VERSION_ONE" ]] || accesses+=" ${ARES_LISTENERS_KEY}"
  ares_check_keys "$ARES_ACCESSES" "$accesses" "$ARES_ACCESS_KEYS"
  for field in ${ares_keys["$ARES_ACCESSES"]}; do
    ares_check_type "${ARES_ACCESSES}.${field}" seq
  done
}

# Refuses an entry of a resource list that is not a mapping with exactly the keys of its kind.
# Takes the entry's path and the keys. Assumes it runs inside a reader that loaded the records, and
# that it is called plainly, so that a refusal ends the run.
ares_check_entry() {
  ares_check_type "$1" map
  ares_check_keys "$1" "$2" "$2"
}

# Refuses a port that is not a whole number from the smallest one given to 65535. Takes the port's
# path and that smallest one. Assumes it runs inside a reader that loaded the records, and that it is
# called plainly, so that a refusal ends the run.
ares_check_port() {
  local path="$1"
  local smallest="$2"
  ares_check_type "$path" int
  if (( ${#ares_value["$path"]} > ARES_PORT_DIGITS )) || (( 10#${ares_value["$path"]} > ARES_LARGEST_PORT || 10#${ares_value["$path"]} < smallest )); then
    ares_at "$path"
    refuse_cfg "$(ares_shown "$path") ${ares_value["$path"]@Q} must be a whole number from ${smallest} to ${ARES_LARGEST_PORT}"
  fi
}

# Whether the text is an IPv6 address Ares takes: Ares knows fewer places for a closing IPv4 address than
# is_ipv6_literal does. Assumes it runs where is_ipv6_literal is defined.
is_ares_ipv6_literal() {
  local text="$1"
  local before_ipv4='(::(ffff(:0{1,4})?:)?|([[:xdigit:]]{1,4}:){1,4}:|([[:xdigit:]]{1,4}:){6})'
  is_ipv6_literal "$text" || return 1
  [[ "$text" != *.* || "$text" =~ ^${before_ipv4}[[:digit:].]+$ ]]
}

# Refuses the host of a version 2 network entry that is not one Ares takes: "*", an address, or a host
# name of labels of at most 63 characters, 253 in all before a closing dot. Takes the host's path.
# Assumes it runs inside a reader that loaded the records, after ares_check_text took the host, and
# that it is called plainly, so that a refusal ends the run.
ares_check_connection_host() {
  local host="${ares_value["$1"]}"
  local bare="${host%.}"
  local label='[[:alnum:]]([[:alnum:]-]{0,61}[[:alnum:]])?'
  local LC_ALL=C
  if [[ "$host" == "*" ]] || is_ipv4_literal "$host" || is_ares_ipv6_literal "$host"; then
    return 0
  fi
  if [[ "$host" =~ ^${label}(\.${label})*\.?$ && ! "$host" =~ ^([[:digit:]]+\.){3}[[:digit:]]+\.?$ ]] && (( ${#bare} <= 253 )); then
    return 0
  fi
  ares_at "$1"
  refuse_cfg "$(ares_shown "$1") ${host@Q} is neither localhost, an IPv4 or IPv6 address, '*' nor a host name"
}

# Refuses an address a listener accepts connections from that is neither an IPv4 or IPv6 address nor
# one with a prefix length, written as Ares takes it. Takes its path. Assumes it runs inside a reader
# that loaded the records, and that it is called plainly, so that a refusal ends the run.
ares_check_source() {
  local path="$1"
  local source
  local address
  local prefix="0"
  local longest=128
  ares_check_text "$path" no-placeholder
  source="${ares_value["$path"]}"
  address="${source%%/*}"
  [[ "$source" != */* ]] || prefix="${source#*/}"
  ! is_ipv4_literal "$address" || longest=32
  if { is_ipv4_literal "$address" || is_ares_ipv6_literal "$address"; } && [[ "$prefix" =~ ^(0|[123456789][0123456789]{0,2})$ ]] && (( prefix <= longest )); then
    return 0
  fi
  ares_at "$path"
  refuse_cfg "$(ares_shown "$path") ${source@Q} is neither an IPv4 or IPv6 address nor a range of them such as 192.0.2.0/24"
}

# Refuses a listener entry that opens a port to other machines in a way that cannot hold: one with only
# one of the two keys, where an empty list of addresses counts as none, as in Ares; one that exposes a
# port the system picks; and an exposed port some entry listens on, or that stands before two different
# ports. Takes the list's path and the entry's index. Assumes it runs inside a reader that loaded the
# records, after the types of every entry were checked, and that it is called plainly, so that a
# refusal ends the run.
ares_check_exposure() {
  local list="$1"
  local entry="${list}[$2]"
  local exposed="${ares_value["${entry}.exposeOnThePort"]:-}"
  local listened="${ares_value["${entry}.listenOnThePort"]}"
  local index
  ares_at "$entry"
  if [[ -z "$exposed" ]]; then
    (( ${ares_count["${entry}.acceptConnectionsFrom"]:-0} == 0 )) || refuse_cfg "$(ares_shown "$entry") has acceptConnectionsFrom but no exposeOnThePort; write both or neither"
    return 0
  fi
  if (( ${ares_count["${entry}.acceptConnectionsFrom"]:-0} == 0 )); then
    refuse_cfg "$(ares_shown "$entry") has exposeOnThePort but names no address in acceptConnectionsFrom; write both or neither"
  fi
  ares_at "${entry}.exposeOnThePort"
  if [[ "$listened" == "0" ]]; then
    refuse_cfg "$(ares_shown "$entry") exposes a port the system picks, as listenOnThePort is 0; name the port the code listens on"
  fi
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    if [[ "${ares_value["${list}[${index}].listenOnThePort"]}" == "$exposed" ]]; then
      refuse_cfg "exposeOnThePort ${exposed} is also a listenOnThePort, so the code could take the port itself; expose another port"
    fi
    if [[ "${ares_value["${list}[${index}].exposeOnThePort"]:-}" == "$exposed" && "${ares_value["${list}[${index}].listenOnThePort"]}" != "$listened" ]]; then
      refuse_cfg "exposeOnThePort ${exposed} stands before two different ports; expose each listenOnThePort on a port of its own"
    fi
  done
}

# Refuses every listener entry whose structure, type or combination of keys is not the schema's. The
# list may be absent, which version 1 always is. Assumes it runs inside a reader that loaded the
# records, and that it is called plainly, so that a refusal ends the run.
ares_check_listener_entries() {
  local list="${ARES_ACCESSES}.${ARES_LISTENERS_KEY}"
  local entry
  local index
  local item
  for (( index = 0; index < ${ares_count["$list"]:-0}; index++ )); do
    entry="${list}[${index}]"
    ares_check_type "$entry" map
    ares_check_keys "$entry" "$ARES_LISTENER_KEYS" "$ARES_LISTENER_REQUIRED"
    ares_check_port "${entry}.listenOnThePort" 0
    if [[ -n "${ares_type["${entry}.exposeOnThePort"]:-}" ]]; then
      ares_check_port "${entry}.exposeOnThePort" "$ARES_SMALLEST_EXPOSED_PORT"
    fi
    if [[ -n "${ares_type["${entry}.acceptConnectionsFrom"]:-}" ]]; then
      ares_check_type "${entry}.acceptConnectionsFrom" seq
      for (( item = 0; item < ares_count["${entry}.acceptConnectionsFrom"]; item++ )); do
        ares_check_source "${entry}.acceptConnectionsFrom[${item}]"
      done
    fi
  done
  for (( index = 0; index < ${ares_count["$list"]:-0}; index++ )); do
    ares_check_exposure "$list" "$index"
  done
}

# Refuses every entry of the resource lists whose structure or type is not the schema's: a file
# entry's path and five booleans, a network entry's host, its port from 0 to 65535 and, in version 1,
# three booleans, a listener entry, a command as text or as a mapping of the command and its arguments, a thread entry's
# number and class, a package entry's name, and a timeout of at least one millisecond. Assumes it
# runs inside a reader that loaded the records, and that it is called plainly, so that a refusal
# ends the run.
ares_check_resource_entries() {
  local list
  local entry
  local index
  local item
  local key
  local network_keys="$ARES_CONNECTION_KEYS"
  [[ "$ares_version" != "$ARES_POLICY_VERSION_ONE" ]] || network_keys="$ARES_NETWORK_KEYS"
  list="${ARES_ACCESSES}.regardingFileSystemInteractions"
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    entry="${list}[${index}]"
    ares_check_entry "$entry" "$ARES_FILE_KEYS"
    ares_check_text "${entry}.onThisPathAndAllPathsBelow"
    for key in readAllFiles overwriteAllFiles createAllFiles executeAllFiles deleteAllFiles; do
      ares_check_type "${entry}.${key}" bool
    done
  done
  list="${ARES_ACCESSES}.regardingNetworkConnections"
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    entry="${list}[${index}]"
    ares_check_entry "$entry" "$network_keys"
    ares_check_text "${entry}.onTheHost" no-placeholder
    ares_check_port "${entry}.onThePort" 0
    if [[ "$ares_version" == "$ARES_POLICY_VERSION_TWO" ]]; then
      ares_check_connection_host "${entry}.onTheHost"
    else
      for key in openConnections sendData receiveData; do
        ares_check_type "${entry}.${key}" bool
      done
    fi
  done
  ares_check_listener_entries
  list="${ARES_ACCESSES}.regardingCommandExecutions"
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    entry="${list}[${index}]"
    if [[ "${ares_type["$entry"]}" == "str" ]]; then
      ares_check_text "$entry"
      continue
    fi
    ares_check_entry "$entry" "$ARES_COMMAND_KEYS"
    ares_check_text "${entry}.executeTheCommand"
    ares_check_type "${entry}.withTheseArguments" seq
    for (( item = 0; item < ares_count["${entry}.withTheseArguments"]; item++ )); do
      ares_check_text "${entry}.withTheseArguments[${item}]"
    done
  done
  list="${ARES_ACCESSES}.regardingThreadCreations"
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    entry="${list}[${index}]"
    ares_check_entry "$entry" "$ARES_THREAD_KEYS"
    ares_check_type "${entry}.createTheFollowingNumberOfThreads" int
    ares_check_text "${entry}.ofThisClass" no-placeholder
  done
  list="${ARES_ACCESSES}.regardingPackageImports"
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    entry="${list}[${index}]"
    ares_check_entry "$entry" "$ARES_PACKAGE_KEYS"
    ares_check_text "${entry}.importTheFollowingPackage" no-placeholder
  done
  list="${ARES_ACCESSES}.regardingTimeouts"
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    entry="${list}[${index}]"
    ares_check_entry "$entry" "$ARES_TIMEOUT_KEYS"
    ares_check_type "${entry}.timeout" int
    if [[ "${ares_value["${entry}.timeout"]}" == "0" ]]; then
      ares_at "${entry}.timeout"
      refuse_cfg "$(ares_shown "${entry}.timeout") '0' must be a whole number of milliseconds of at least 1"
    fi
  done
}

# Reads an Ares 2 policy far enough to know the programming language configuration it names, and
# sets ares_configuration_name to it and ares_configuration_location to where it is written. The top
# level is checked as parse_ares_policy checks it, so a malformed file is refused here already.
# Takes the policy file. Assumes the file was found readable, and that it is called plainly, so that
# a refusal ends the run. PARSE_LOCATION is left empty.
ares_read_configuration_name() {
  local ares_file="$1"
  local ares_version=""
  local records
  local -A ares_type=()
  local -A ares_value=()
  local -A ares_line=()
  local -A ares_keys=()
  local -A ares_count=()
  records="$(new_scratch_file phobos-ares-records.XXXXXX)"
  read_yaml_subset "$ares_file" "$records"
  ares_load_records "$records"
  rm -f "$records"
  ares_check_root
  ares_configuration_name="${ares_value["${ARES_SUPERVISED}.theFollowingProgrammingLanguageConfigurationIsUsed"]}"
  ares_at "${ARES_SUPERVISED}.theFollowingProgrammingLanguageConfigurationIsUsed"
  ares_configuration_location="$PARSE_LOCATION"
  PARSE_LOCATION=""
}

# Whether a configuration file is an Ares 2 policy, which is decided by its name alone: one ending
# in .yaml or .yml. Takes the file's path. Needs no environment.
is_ares_policy_file() {
  [[ "$1" == *.yaml || "$1" == *.yml ]]
}

# Loads the programming language configuration the Ares 2 policies among the configuration files
# name, and sets ARES_SELECTED_CONFIGURATION to its name, or to nothing when no file is an Ares
# policy. Two Ares policies that name different configurations are refused, even where their bases
# agree, because one run has one base and one set of placeholder values, and so is a configuration
# with no file. Takes the folder of phobos-policysystem.sh and the configuration files. Assumes it
# is called plainly, so that a refusal ends the run, and leaves PARSE_LOCATION empty.
ares_select_language_configuration() {
  local home="$1"
  local cfg
  local ares_configuration_name=""
  local ares_configuration_location=""
  local first=""
  local first_file=""
  shift
  ARES_SELECTED_CONFIGURATION=""
  for cfg in "$@"; do
    is_ares_policy_file "$cfg" || continue
    ares_read_configuration_name "$cfg"
    if [[ -n "$first" && "$ares_configuration_name" != "$first" ]]; then
      PARSE_LOCATION="$ares_configuration_location"
      refuse_cfg "this policy names the programming language configuration ${ares_configuration_name@Q} and ${first_file@Q} names ${first@Q}; one run has one base and one set of placeholder values, so every Ares 2 policy of a run names the same configuration"
    fi
    first="$ares_configuration_name"
    first_file="$cfg"
    PARSE_LOCATION="$ares_configuration_location"
    refuse_unknown_language_configuration "$ares_configuration_name" "$home"
    PARSE_LOCATION=""
  done
  if [[ -n "$first" ]]; then
    PARSE_LOCATION="$ares_configuration_location"
    load_language_configuration "$first" "$home"
    PARSE_LOCATION=""
    ARES_SELECTED_CONFIGURATION="$first"
  fi
}

# Prints the directory the enforcer changes into before it runs the command: the value of the last
# --chdir in the tail flags, which is the one phobos-landlock-filesystem-and-networksystem keeps.
# Prints nothing when the tail flags name none or the file is absent, and never substitutes a
# current directory for it. Reads the tail flags as write_spec does, a "#" starting a comment and
# the rest split on white space. Takes the tail flags file. Needs no environment.
tail_flags_working_directory() {
  local file="$1"
  local -a words=()
  local index
  local found=""
  [[ -n "$file" && -f "$file" ]] || return 0
  read -ra words <<< "$(sed -E 's/#.*$//' "$file" | tr '\n' ' ')"
  for (( index = 0; index + 1 < ${#words[@]}; index++ )); do
    if [[ "${words[index]}" == "--chdir" ]]; then
      found="${words[index + 1]}"
    fi
  done
  printf '%s' "$found"
}

# Refuses a project root that a relative path or ${PROJECT_ROOT} cannot be resolved against: none,
# or a relative one. Takes the project root and the value that needs it. Assumes PARSE_LOCATION
# names the value's line and that it is called plainly, so that a refusal ends the run.
ares_refuse_unusable_project_root() {
  local project_root="$1"
  local value="$2"
  if [[ -z "$project_root" ]]; then
    refuse_cfg "this run has no project root to resolve ${value@Q} against; give --project-root, or write the absolute path"
  fi
  if [[ "$project_root" != /* ]]; then
    refuse_cfg "the project root ${project_root@Q}, the last --chdir of the tail flags, is relative, so ${value@Q} cannot be resolved against it; give --project-root, or write the absolute path"
  fi
}

# Sets ares_expanded to the path with each ${name} replaced: ${PROJECT_ROOT} by the project root,
# and every other placeholder by the value the programming language configuration determines for
# it, on its first use. An unterminated "${" is refused, and so are a placeholder the configuration
# does not name and one it cannot determine. Takes the path and the project root. Assumes
# PARSE_LOCATION names the path's line, that a programming language configuration was loaded, and
# that it is called plainly, so that a refusal ends the run.
ares_expand_placeholders() {
  local rest="$1"
  local project_root="$2"
  local name
  local location="$PARSE_LOCATION"
  ares_expanded=""
  while [[ "$rest" == *"$ARES_PLACEHOLDER_OPEN"* ]]; do
    ares_expanded+="${rest%%"$ARES_PLACEHOLDER_OPEN"*}"
    rest="${rest#*"$ARES_PLACEHOLDER_OPEN"}"
    if [[ "$rest" != *"}"* ]]; then
      refuse_cfg "${1@Q} opens a placeholder with \${ that it does not close"
    fi
    name="${rest%%\}*}"
    rest="${rest#*\}}"
    if [[ "$name" == "$ARES_PROJECT_ROOT_PLACEHOLDER" ]]; then
      ares_refuse_unusable_project_root "$project_root" "$1"
      ares_expanded+="$project_root"
      continue
    fi
    determine_language_placeholder "$name"
    PARSE_LOCATION="$location"
    debug_log policy "\${${name}} is ${LANGUAGE_PLACEHOLDER_VALUE}, from ${LANGUAGE_CONFIGURATION_NAME}"
    ares_expanded+="$LANGUAGE_PLACEHOLDER_VALUE"
  done
  ares_expanded+="$rest"
}

# Says why a project root cannot be trusted as the place a policy's paths start from, or says nothing.
# The project root must be a real project directory: not "/", which would make the whole file system
# count as the submission's, and not a path that reaches its directory through a symbolic link, which
# the submission or whoever wrote the link could aim elsewhere. A root that does not exist is left to the
# callers that refuse it. Prints the reason and returns 0 when the root is unusable, and prints nothing
# and returns 1 when it is fine. Takes the project root. Assumes GNU realpath, which
# refuse_missing_realpath has established.
unreal_project_root_reason() {
  local project_root="$1"
  local canonical
  local resolved
  canonical="$(realpath --canonicalize-missing --no-symlinks -- "$project_root")"
  if [[ "$canonical" == "/" ]]; then
    printf '%s' "it is the root of the file system, which no project directory is"
    return 0
  fi
  resolved="$(realpath -e -- "$project_root" 2>/dev/null)" || return 1
  if [[ "$resolved" != "$canonical" ]]; then
    printf '%s' "it reaches its directory through a symbolic link and resolves to ${resolved@Q}"
    return 0
  fi
  return 1
}

# Refuses an imported path that reaches the project root by any way but its real path. The project root
# usually holds the submission's checkout, so a link the submission placed there would make the grant land
# where the link points, which the policy does not say. The path is walked one component at a time, each
# prefix resolved through its links. The first prefix that resolves to the project root's resolved name, or
# below it, is where the path enters the root: it must resolve to the root itself, under whatever name the
# path spells it, or be the real path already, and every component after it must be a real directory or
# file, resolving to exactly its parent plus its own name. A link before that point that leads away from
# the root, such as /bin to /usr/bin, is not the submission's to place and stays allowed. The project root
# itself must be a real directory, which unreal_project_root_reason decides: "/" and a root that reaches
# its directory through a link are refused, as is a root with a '..' segment, since what lies below it
# cannot be told from a link. A path that never enters the root, every path when there is no project root, and every path under
# a project root that does not exist, which no existing path can lie under, is not refused here. The check is made when the specification is built; the residual is
# stated in SECURITY.md. Takes the absolute path, which exists, the project root, which may be empty, and
# the value as written for the message. Assumes GNU realpath, which refuse_missing_realpath has
# established, and PARSE_LOCATION naming the value's line, and that it is called plainly, so that a
# refusal ends the run.
refuse_link_inside_project_root() {
  local path="$1"
  local project_root="$2"
  local value="$3"
  local canonical
  local resolved_root
  local component
  local prefix=""
  local current
  local previous=""
  local entered=0
  local reason
  local -a components=()
  [[ -n "$project_root" ]] || return 0
  if [[ "/${project_root}/" == */../* ]]; then
    refuse_cfg "the project root ${project_root@Q} holds a '..' segment, so what lies below it cannot be told from a link; give it without one"
  fi
  if reason="$(unreal_project_root_reason "$project_root")"; then
    refuse_cfg "the project root ${project_root@Q} must be the real path of a project directory: ${reason}"
  fi
  resolved_root="$(realpath -e -- "$project_root" 2>/dev/null)" || return 0
  canonical="$(realpath --canonicalize-missing --no-symlinks -- "$path")"
  IFS=/ read -ra components <<< "${canonical#/}"
  for component in "${components[@]}"; do
    [[ -n "$component" ]] || continue
    prefix="${prefix}/${component}"
    current="$(realpath -e -- "$prefix" 2>/dev/null)" || refuse_cfg "onThisPathAndAllPathsBelow ${value@Q} cannot be resolved"
    if (( ! entered )); then
      if [[ "$current" == "$resolved_root" || "$current" == "${resolved_root%/}/"* ]]; then
        if [[ "$current" != "$resolved_root" && "$current" != "$prefix" ]]; then
          refuse_cfg "onThisPathAndAllPathsBelow ${value@Q} reaches the project root ${project_root@Q}, which the submission can influence, through the symbolic link ${prefix@Q}, which resolves to ${current@Q}, so the grant would land where the link points and not where the policy says; write the real path"
        fi
        entered=1
      fi
      previous="$current"
      continue
    fi
    if [[ "$current" != "${previous%/}/${component}" ]]; then
      refuse_cfg "onThisPathAndAllPathsBelow ${value@Q} reaches the project root ${project_root@Q}, which the submission can influence, through the symbolic link ${prefix@Q}, which resolves to ${current@Q}, so the grant would land where the link points and not where the policy says; write the real path"
    fi
    previous="$current"
  done
}

# Sets ares_path to the absolute path an onThisPathAndAllPathsBelow value names, or refuses it: "*",
# which would mean the whole file system, a backslash, a placeholder that cannot be expanded, a ".."
# segment, a relative path when the run has no absolute project root, a wildcard character, and a
# path that does not exist, in every section, because Ares does not say whether a path is a file or
# a directory and the filesystem layer would create a missing changeable one as an empty file, and a
# path that reaches the project root through a symbolic link or another name for it, so that it
# resolves somewhere else than it is written.
# Takes the value, the project root and the section the row is for. Assumes PARSE_LOCATION names the
# value's line, and that it is called plainly, so that a refusal ends the run.
ares_resolve_policy_path() {
  local value="$1"
  local project_root="$2"
  local section="$3"
  local ares_expanded=""
  if [[ "$value" == "*" ]]; then
    refuse_cfg "onThisPathAndAllPathsBelow '*' would grant these rights on the whole file system; name the directory instead"
  fi
  if [[ "$value" == *\\* ]]; then
    refuse_cfg "onThisPathAndAllPathsBelow ${value@Q} holds a backslash, which Ares reads as a separator on Windows and Linux reads as part of a name; write the path with slashes"
  fi
  ares_expand_placeholders "$value" "$project_root"
  ares_path="$ares_expanded"
  if [[ "/${ares_path}/" == */../* ]]; then
    refuse_cfg "onThisPathAndAllPathsBelow ${value@Q} holds a '..' segment, which Ares refuses too"
  fi
  if [[ "$ares_path" != /* ]]; then
    ares_refuse_unusable_project_root "$project_root" "$value"
    ares_path="${project_root%/}/${ares_path}"
  fi
  refuse_relative_path "$ares_path" "$section"
  refuse_wildcard_path "$ares_path" "$section"
  refuse_missing_path "$ares_path" "$section"
  refuse_link_inside_project_root "$ares_path" "$project_root" "$value"
}

# Whether the folded base already grants this section's right on the imported path: the base's
# file for the same section names a path that exists and that, both resolved through their
# symbolic links as the filesystem layer resolves them, is the imported path or an ancestor of it.
# realpath -e is used rather than resolve_symlinks, which passes a path it cannot resolve through
# as written: here a failed resolution has to mean "not covered", never a lexical comparison. For
# an existing path both give the same answer. The root resolves to "/", and "${x%/}/" of it is "/",
# so the root is an ancestor of every path. Takes the section file name without ".paths", the
# absolute imported path, which exists, and the directory the base policies were folded into. A
# missing base path is no ancestor, because the filesystem layer drops a missing read or execute
# path. Assumes GNU realpath, which refuse_missing_realpath has established.
ares_row_covered_by_base() {
  local section="$1"
  local path="$2"
  local base_dir="$3"
  local resolved_path
  local candidate
  local resolved_candidate
  [[ -s "${base_dir}/${section}.paths" ]] || return 1
  resolved_path="$(realpath -e -- "$path" 2>/dev/null)" || return 1
  while IFS= read -r candidate; do
    [[ -n "$candidate" ]] || continue
    resolved_candidate="$(realpath -e -- "$candidate" 2>/dev/null)" || continue
    [[ "$resolved_path" == "$resolved_candidate" ]] && return 0
    [[ "$resolved_path" == "${resolved_candidate%/}/"* ]] && return 0
  done < "${base_dir}/${section}.paths"
  return 1
}

# Writes one imported file system row into the parse directory, unless the folded base already
# grants that right on that path, in which case it counts the row in ares_skipped and writes
# nothing. Takes the parse directory, the section file name without ".paths", the absolute path
# and the base directory. Assumes it runs inside parse_ares_policy.
ares_write_row() {
  local tdir="$1"
  local section="$2"
  local path="$3"
  local base_dir="$4"
  if [[ -n "$base_dir" ]] && ares_row_covered_by_base "$section" "$path" "$base_dir"; then
    ares_skipped=$(( ares_skipped + 1 ))
    return 0
  fi
  printf '%s\n' "$path" >> "${tdir}/${section}.paths"
  ares_rows=$(( ares_rows + 1 ))
}

# Maps one file system entry onto the sections its granted rights name: readAllFiles to read,
# overwriteAllFiles to write, createAllFiles to create and create-symlink, since Ares counts
# createSymbolicLink as creation, executeAllFiles to execute, deleteAllFiles to delete, and
# createAllFiles with deleteAllFiles to refer as well, since Ares lets such an entry move files. An
# entry that grants nothing writes nothing. Takes the parse directory, the entry's path, the project
# root and the base directory. Assumes it runs inside parse_ares_policy, and that it is called
# plainly, so that a refusal ends the run.
ares_map_file_entry() {
  local tdir="$1"
  local entry="$2"
  local project_root="$3"
  local base_dir="$4"
  local value="${ares_value["${entry}.onThisPathAndAllPathsBelow"]}"
  local read="${ares_value["${entry}.readAllFiles"]}"
  local write="${ares_value["${entry}.overwriteAllFiles"]}"
  local create="${ares_value["${entry}.createAllFiles"]}"
  local execute="${ares_value["${entry}.executeAllFiles"]}"
  local delete="${ares_value["${entry}.deleteAllFiles"]}"
  local ares_path=""
  local section
  local -a sections=()
  [[ "$read" == "true" ]] && sections+=( read )
  [[ "$write" == "true" ]] && sections+=( write )
  [[ "$create" == "true" ]] && sections+=( create symlink )
  [[ "$execute" == "true" ]] && sections+=( execute )
  [[ "$delete" == "true" ]] && sections+=( delete )
  [[ "$create" == "true" && "$delete" == "true" ]] && sections+=( refer )
  (( ${#sections[@]} > 0 )) || return 0
  ares_at "${entry}.onThisPathAndAllPathsBelow"
  ares_resolve_policy_path "$value" "$project_root" "${sections[0]}"
  for section in "${sections[@]}"; do
    ares_write_row "$tdir" "$section" "$ares_path" "$base_dir"
  done
}

# Sets ares_rule to the [connect] line one network entry becomes, or refuses the entry: localhost,
# an IPv4 or an IPv6 address with a port, or for a loopback address with port 0 every port, a host
# name or "*" with a port, each as a .cfg line would write it, so that append_connect_rule judges it
# as it judges one. A host name ending in a dot, any host but loopback with port 0 unless the third
# argument is "every-port", and anything Ares's host pattern does not admit are refused here, where
# the entry's line is known. Takes the host, the port and that optional word, which a version 2 entry
# gives. Assumes PARSE_LOCATION names the entry's line and that it is called plainly, so that a
# refusal ends the run.
ares_network_rule_line() {
  local host="$1"
  local port="$2"
  local every=0
  local refused=0
  if [[ "$port" == "0" ]]; then
    every=1
    port="*"
    [[ "${3:-}" == "every-port" ]] || refused=1
  fi
  if [[ "$host" == "localhost" ]]; then
    if (( every )); then ares_rule="allow localhost"; else ares_rule="allow localhost:${port}"; fi
  elif is_ipv4_literal "$host" || is_ipv6_literal "$host"; then
    if (( refused )) && ! is_loopback_host "$host"; then
      refuse_cfg "onTheHost ${host@Q} with onThePort 0 would permit every port of a host other than loopback; name the port"
    fi
    if is_ipv6_literal "$host"; then
      if (( every )); then ares_rule="allow [${host}]"; else ares_rule="allow [${host}]:${port}"; fi
    else
      ares_rule="allow ${host}:${port}"
    fi
  elif [[ "$host" == "*" ]]; then
    if (( refused )); then
      refuse_cfg "onTheHost '*' with onThePort 0 would permit every host on every port; name the port"
    fi
    ares_rule="allow *:${port}"
  elif [[ "$host" == *. ]]; then
    refuse_cfg "onTheHost ${host@Q} ends in a dot; drop the dot, since the egress broker compares host names without it"
  elif [[ "$host" =~ $ARES_HOST_NAME_PATTERN ]]; then
    if (( refused )); then
      refuse_cfg "onTheHost ${host@Q} with onThePort 0 would permit every port of a host other than loopback; name the port"
    fi
    ares_rule="allow ${host}:${port}"
  else
    refuse_cfg "onTheHost ${host@Q} is neither localhost, an IPv4 or IPv6 address, '*' nor a host name"
  fi
}

# Writes the [connect] rule of one network entry twice, once for TCP and once for UDP, since Ares's
# connect covers stream and datagram sockets, and counts the entry. Takes the entry's path, the rules
# file and, for an entry whose port 0 means every port of any host, "every-port". Assumes it runs
# inside parse_ares_policy, and that it is called plainly, so that a refusal ends the run.
ares_write_connect_rules() {
  local entry="$1"
  local net="$2"
  local host="${ares_value["${entry}.onTheHost"]}"
  local port="${ares_value["${entry}.onThePort"]}"
  local ports="port ${port}"
  local ares_rule=""
  ares_at "$entry"
  ares_network_rule_line "$host" "$port" "${3:-}"
  [[ "$port" != "0" ]] || ports="every port"
  if [[ "$host" == "*" ]]; then
    _log "NOTICE: $(ares_shown "$entry") in ${ares_file@Q} permits every host on ${ports}, over TCP and UDP."
  fi
  append_connect_rule "$ares_rule" "$net"
  append_connect_rule "${ares_rule} udp" "$net"
  ares_network_entries=$(( ares_network_entries + 1 ))
}

# Maps one network entry. In version 2 the entry is the grant, and its port 0 means every port of any
# host. In version 1 all three flags true becomes the entry's [connect] rules; all three false
# becomes nothing; any other combination is refused, because Phobos cannot let a connection be
# opened while forbidding sending or receiving on it, and granting the connection would permit more
# than the policy states. Takes the entry's path and the rules file. Assumes it runs inside
# parse_ares_policy, and that it is called plainly, so that a refusal ends the run.
ares_map_network_entry() {
  local entry="$1"
  local net="$2"
  local open="${ares_value["${entry}.openConnections"]:-}"
  local send="${ares_value["${entry}.sendData"]:-}"
  local receive="${ares_value["${entry}.receiveData"]:-}"
  local granted=""
  local withheld=""
  local flag
  if [[ "$ares_version" == "$ARES_POLICY_VERSION_TWO" ]]; then
    ares_write_connect_rules "$entry" "$net" every-port
    return 0
  fi
  [[ "$open$send$receive" != "falsefalsefalse" ]] || return 0
  ares_at "$entry"
  if [[ "$open$send$receive" != "truetruetrue" ]]; then
    for flag in openConnections sendData receiveData; do
      if [[ "${ares_value["${entry}.${flag}"]}" == "true" ]]; then granted+=" ${flag}"; else withheld+=" ${flag}"; fi
    done
    refuse_cfg "$(ares_shown "$entry") grants${granted} but not${withheld}, and Phobos cannot let a connection be opened while forbidding sending or receiving on it; grant all three or none"
  fi
  ares_write_connect_rules "$entry" "$net"
}

# Maps one listener entry: its port becomes a [bind] rule for TCP and one for UDP, port 0 included,
# which means a port the system picks in both formats. A port it exposes becomes one [accept] rule
# with every address it accepts, which is for TCP alone, as [accept] is. Takes the entry's path, the
# bind rules file and the accept rules file. Assumes it runs inside parse_ares_policy after
# ares_check_listener_entries, and that it is called plainly, so that a refusal ends the run.
ares_map_listener_entry() {
  local entry="$1"
  local bind="$2"
  local accept="$3"
  local port="${ares_value["${entry}.listenOnThePort"]}"
  local exposed="${ares_value["${entry}.exposeOnThePort"]:-}"
  local sources=""
  local item
  ares_at "$entry"
  append_bind_rule "allow ${port}" "$bind"
  append_bind_rule "allow ${port} udp" "$bind"
  ares_listener_entries=$(( ares_listener_entries + 1 ))
  [[ -n "$exposed" ]] || return 0
  for (( item = 0; item < ares_count["${entry}.acceptConnectionsFrom"]; item++ )); do
    sources+="${sources:+, }${ares_value["${entry}.acceptConnectionsFrom[${item}]"]}"
  done
  append_accept_rule "expose ${exposed} to ${port} from ${sources}" "$accept"
  ares_exposed_entries=$(( ares_exposed_entries + 1 ))
}

# Whether the first whole number is smaller than the second, compared as digit strings so that
# no length overflows the arithmetic. Takes two strings of digits without leading zeros.
# Needs no environment.
digits_less_than() {
  local left="$1"
  local right="$2"
  if (( ${#left} != ${#right} )); then
    (( ${#left} < ${#right} ))
    return
  fi
  [[ "$left" < "$right" ]]
}

# Prints a whole number of milliseconds as seconds with exactly three decimals, by moving the
# decimal point, so that no value is rounded and none can overflow the arithmetic. A rounding of
# a value below one second to zero would switch the timeout off, which is why nothing here rounds.
# Takes the digits as the schema check accepted them. Needs no environment.
ares_millis_to_timeout() {
  local digits="${1#"${1%%[!0]*}"}"
  local seconds
  local millis
  while (( ${#digits} < 4 )); do
    digits="0${digits}"
  done
  seconds="${digits:0:${#digits}-3}"
  millis="${digits: -3}"
  seconds="${seconds#"${seconds%%[!0]*}"}"
  printf '%s.%s' "${seconds:-0}" "$millis"
}

# Imports the tightest of the policy's timeouts, as Ares computes it, into PARSED_TIMEOUT through
# set_parsed_timeout, which refuses one too long for the arithmetic; an empty list imports none and
# says so. Sets ares_timeout_text to what the summary says about it. Assumes it runs inside
# parse_ares_policy, and that it is called plainly, so that a refusal ends the run.
ares_map_timeouts() {
  local list="${ARES_ACCESSES}.regardingTimeouts"
  local index
  local value
  local tightest=""
  local tightest_path=""
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    value="${ares_value["${list}[${index}].timeout"]}"
    if [[ -z "$tightest" ]] || digits_less_than "$value" "$tightest"; then
      tightest="$value"
      tightest_path="${list}[${index}].timeout"
    fi
  done
  if [[ -z "$tightest" ]]; then
    ares_timeout_text="no timeout imported, as regardingTimeouts is empty"
    return 0
  fi
  ares_at "$tightest_path"
  if (( ${#tightest} > PHB_LARGEST_TIMEOUT_SECOND_DIGITS + 3 )); then
    refuse_cfg "$(ares_shown "$tightest_path") ${tightest@Q} milliseconds has more than ${PHB_LARGEST_TIMEOUT_SECOND_DIGITS} digits of seconds, which is not a time but a number the arithmetic would read as another one"
  fi
  set_parsed_timeout "$(ares_millis_to_timeout "$tightest")"
  ares_timeout_text="a timeout of ${PARSED_TIMEOUT} s imported, which bounds the whole run, not only the supervised code"
}

# Prints the one line every imported file gets: what was imported, what the base already covered,
# and what Phobos does not enforce. A version 2 file's line also counts its listeners and the
# categories of its test behaviour. Takes nothing. Assumes it runs inside parse_ares_policy.
ares_report_summary() {
  local commands="${ares_count["${ARES_ACCESSES}.regardingCommandExecutions"]}"
  local threads="${ares_count["${ARES_ACCESSES}.regardingThreadCreations"]}"
  local packages="${ares_count["${ARES_ACCESSES}.regardingPackageImports"]}"
  local listeners=""
  local behaviour=""
  local -a categories=()
  if [[ "$ares_version" == "$ARES_POLICY_VERSION_TWO" ]]; then
    read -ra categories <<< "${ares_keys["${ARES_SUPERVISED}.theFollowingTestBehaviorIsConfigured"]:-}"
    listeners=" network listener entries imported, each as a TCP and a UDP bind: ${ares_listener_entries}, of them exposed to other machines over TCP: ${ares_exposed_entries};"
    behaviour=", test behaviour categories ${#categories[@]}"
  fi
  _log "Ares 2 policy ${ares_file@Q} (${LANGUAGE_CONFIGURATION_NAME}): file system rows imported: ${ares_rows}; network entries imported, each as a TCP and a UDP rule: ${ares_network_entries};${listeners} file system rows already covered by the base policy: ${ares_skipped}, for which Phobos adds nothing, as their narrower intent is enforced by Ares inside the JVM, not by Phobos; ${ares_timeout_text}; not enforced by Phobos: command entries ${commands}, thread entries ${threads}, package entries ${packages}${behaviour}, and the test-class exemption, since test classes get no exemption from Phobos."
}

# Reads one Ares 2 policy as an exercise configuration. Its file system rows go into the
# "<right>.paths" files of a fresh directory, its network entries into net.rules and its listener
# entries into bind.rules and accept.rules, as parse_cfg_policy writes them, and its tightest timeout
# into PARSED_TIMEOUT. Sets PARSED_FS_DIR, PARSED_NET_FILE, PARSED_BIND_FILE and PARSED_ACCEPT_FILE,
# the last two of which a version 1 policy leaves empty, PARSED_ARES_CONFIGURATION to the configuration it names and PARSED_ARES_SKIPPED to the
# number of rows the base already covered. Takes the policy file, the project root, which may be
# empty, and the directory the base policies were folded into. Assumes the programming language
# configuration the policy names was loaded by ares_select_language_configuration, and that it is
# called plainly, never in a subshell, so that a refusal ends the run.
parse_ares_policy() {
  local ares_file="$1"
  local ares_version=""
  local project_root="$2"
  local base_dir="$3"
  local tdir
  local records
  local right
  local index
  local list
  local configuration
  local -A ares_type=()
  local -A ares_value=()
  local -A ares_line=()
  local -A ares_keys=()
  local -A ares_count=()
  local ares_rows=0
  local ares_skipped=0
  local ares_network_entries=0
  local ares_listener_entries=0
  local ares_exposed_entries=0
  local ares_timeout_text=""
  tdir="$(new_parse_directory)"
  for right in ${PHB_FS_RIGHTS}; do
    : > "${tdir}/${right}.paths"
  done
  : > "${tdir}/net.rules"
  : > "${tdir}/bind.rules"
  : > "${tdir}/accept.rules"
  reset_parsed_limits
  records="${tdir}/ares.records"
  read_yaml_subset "$ares_file" "$records"
  ares_load_records "$records"
  ares_check_root
  configuration="${ares_value["${ARES_SUPERVISED}.theFollowingProgrammingLanguageConfigurationIsUsed"]}"
  if [[ "$configuration" != "${LANGUAGE_CONFIGURATION_NAME:-}" ]]; then
    ares_at "${ARES_SUPERVISED}.theFollowingProgrammingLanguageConfigurationIsUsed"
    refuse_cfg "the programming language configuration ${configuration@Q} was not loaded for this run, which loaded ${LANGUAGE_CONFIGURATION_NAME:-none}"
  fi
  ares_check_supervised_code
  ares_check_resource_entries
  list="${ARES_ACCESSES}.regardingFileSystemInteractions"
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    ares_map_file_entry "$tdir" "${list}[${index}]" "$project_root" "$base_dir"
  done
  list="${ARES_ACCESSES}.regardingNetworkConnections"
  for (( index = 0; index < ares_count["$list"]; index++ )); do
    ares_map_network_entry "${list}[${index}]" "${tdir}/net.rules"
  done
  list="${ARES_ACCESSES}.${ARES_LISTENERS_KEY}"
  for (( index = 0; index < ${ares_count["$list"]:-0}; index++ )); do
    ares_map_listener_entry "${list}[${index}]" "${tdir}/bind.rules" "${tdir}/accept.rules"
  done
  ares_map_timeouts
  PARSE_LOCATION=""
  ares_report_summary
  PARSED_FS_DIR="$tdir"
  PARSED_NET_FILE="${tdir}/net.rules"
  PARSED_BIND_FILE="${tdir}/bind.rules"
  PARSED_ACCEPT_FILE="${tdir}/accept.rules"
  PARSED_ARES_CONFIGURATION="$configuration"
  PARSED_ARES_SKIPPED="$ares_skipped"
}
