//! `cosveil audit <shadow-dir>` offline pre-flight privacy gate:
//! detects high-entropy secrets, AWS keys, JWTs, private keys, JDBC/DSN credentials,
//! structured JSON/XML/YAML/config passwords (including short/weak literals),
//! emails, RFC1918 private IPs, internal domains, local paths, non-ASCII/CJK text & filenames,
//! `.cosveil/` / vault leakage, symlinks/reparse points, unapproved opaque binaries,
//! shadow `.git` history leaks (non-baseline authors, historical credentials, nested `.git`),
//! and unknown business vocabulary.
//!
//! Security guarantees:
//! - Audits the entire handoff tree independently of `.gitignore` (skipping only root `.git`,
//!   which is audited separately for author identity, historical vault files, and commit patches).
//! - Decodes UTF-8 and UTF-16 LE/BE text files instead of silently skipping UTF-16 as binary.
//! - Blocks opaque/binary files unless explicitly approved via `--allow-opaque-ext`.
//! - Redacts raw source lines and secret values from both text and JSON reports by default
//!   (opt-in `--show-snippets` for local inspection).
//! - Exit code contract: `0` when clean, `2` when blocking findings are detected.
//!
//! Owned by the `audit-cli` worker.

use crate::config::{Config, COSVEIL_DIR, SHADOW_STATE_FILE, VAULT_FILE};
use crate::init::{
    is_symlink_or_reparse, metadata_is_symlink_or_reparse, split_identifier_words, IsolatedGitEnv,
};
use crate::l1::shannon_entropy;
use crate::lang::{self, wordlists};
use crate::stemmer;
use crate::types::{
    decode_text_utf8_or_utf16, normalize_rel_path, AuditFinding, AuditReport, CosveilError,
    FindingCategory, LanguageKind, Result, Severity,
};
use crate::vault::{is_cosveil_l1_placeholder, is_cosveil_l3_symbol, Vault};
use once_cell::sync::Lazy;
use regex::Regex;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Safe redacted placeholder used in audit findings when `--show-snippets` is not enabled.
pub const REDACTED_SNIPPET: &str = "[redacted; pass --show-snippets to inspect locally]";

/// Options for `cosveil audit` (frozen public struct).
#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub shadow_dir: PathBuf,
    /// Optional explicit path to `.cosveil/vault.json` (audit works standalone without it).
    pub vault_path: Option<PathBuf>,
    /// Optional explicit path to `.cosveil/config.toml`.
    pub config_path: Option<PathBuf>,
    /// Emit machine-readable JSON instead of human-readable table.
    pub json_output: bool,
}

/// Extended security/reporting controls for `cosveil audit`.
#[derive(Debug, Clone, Default)]
pub struct AuditExtraOptions {
    /// Lowercase file extensions (without leading `.`, e.g. `"png"`) explicitly approved as opaque binaries.
    pub allow_opaque_exts: BTreeSet<String>,
    /// Opt-in flag to include raw source snippets in audit reports (default `false` for nondisclosure).
    pub show_snippets: bool,
}

static RE_PRIVATE_KEY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap());

static RE_AWS_KEY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b").unwrap());

static RE_JWT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b").unwrap()
});

static RE_VENDOR_SECRET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\b(?:sk_live_|sk_test_|whsec_|ghp_|gho_|glpat-|xox[baprs]-|AIza)[A-Za-z0-9_-]{12,}\b",
    )
    .unwrap()
});

static RE_JDBC_CRED: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)jdbc:[a-z0-9_+:-]+://[^\s"'<>`]*[?&;](?:password|passwd|pwd)=([^&;\s"'<>`]+)"#,
    )
    .unwrap()
});

static RE_DSN_CRED: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|oracle)://[^/\s:@"'<>`]+:([^\s"'<>`]+)@([A-Za-z0-9._-]+(?::\d+)?)"#,
    )
    .unwrap()
});

/// Structured JSON string-valued credential field (e.g. `"password": "1234"`, `"apiKey": "admin"`).
static RE_JSON_CRED_STR: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)"([^"\r\n]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?secret|private[_-]?key|webhook[_-]?secret|signing[_-]?key|encryption[_-]?key)[^"\r\n]*)"\s*:\s*"([^"\r\n]+)"#,
    )
    .unwrap()
});

/// Structured JSON numeric credential field (e.g. `"password": 1234`).
static RE_JSON_CRED_NUM: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)"([^"\r\n]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?secret|private[_-]?key|webhook[_-]?secret|signing[_-]?key|encryption[_-]?key)[^"\r\n]*)"\s*:\s*(\d+)\b"#,
    )
    .unwrap()
});

/// Structured XML credential element (e.g. `<password>1234</password>`, `<secret>changeme</secret>`).
static RE_XML_CRED: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)<([A-Za-z0-9_.:-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?secret|private[_-]?key|webhook[_-]?secret|signing[_-]?key|encryption[_-]?key|token)[A-Za-z0-9_.:-]*)(?:\s+[^>]*)?>\s*([^<\r\n]+?)\s*</[A-Za-z0-9_.:-]+>"#,
    )
    .unwrap()
});

static RE_SECRET_ASSIGN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|access[_-]?token|webhook[_-]?secret|client[_-]?secret|auth[_-]?token|bearer[_-]?token|private[_-]?key|signing[_-]?key|encryption[_-]?key))\b\s*(?::=|[:=])\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"',;}\])#]+))"#,
    )
    .unwrap()
});

static RE_EMAIL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap());

static RE_PRIVATE_IP: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\b(?:10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))\b",
    )
    .unwrap()
});

static RE_INTERNAL_DOMAIN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.(?:internal|corp|local|lan|intranet|intra|priv|private|home\.arpa)\b",
    )
    .unwrap()
});

static RE_WIN_PATH: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)\b[a-z]:(?:\\{1,2}|/)(?:Users|Documents and Settings|home|work|projects|dev|src|opt|var|tmp|Temp|ProgramData|workspace)(?:\\{1,2}|/)[^\s"'<>|]+"#,
    )
    .unwrap()
});

static RE_UNIX_HOME_PATH: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?:^|[\s"'(=:,])(/(?:Users/[A-Za-z0-9._-]+(?:/[^\s"'<>)]*)?|home/[A-Za-z0-9._-]+(?:/[^\s"'<>)]*)?))"#)
        .unwrap()
});

static RE_QUOTED_STR: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#""([^"\r\n]*)"|'([^'\r\n]*)'|`([^`\r\n]*)`"#).unwrap());

static RE_JAVA_IMPORT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;").unwrap());

static RE_GO_IMPORT_PATH: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^\s*(?:([A-Za-z_][A-Za-z0-9_]*)\s+)?"([^"]+)"\s*(?://.*)?$"#).unwrap()
});

static RE_GO_SINGLE_IMPORT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^\s*import\s+(?:([A-Za-z_][A-Za-z0-9_]*)\s+)?"([^"]+)"\s*(?://.*)?$"#).unwrap()
});

static RE_XML_TAG_TEXT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"<(?:groupId|artifactId)>\s*([^<\s]+)\s*</(?:groupId|artifactId)>").unwrap()
});

static RE_COSVEIL_PLACEHOLDER_INLINE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?:COSVEIL_(?:SECRET|AWSKEY|JWT|PRIVKEY|PASS|COMMENT)_[A-Za-z0-9_]+|svc-\d+\.example\.test|user\d+@example\.invalid|/workspace/masked_path_\d+)",
    )
    .unwrap()
});

static RE_SAFE_URL_HOST: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)https?://(?:www\.w3\.org|maven\.apache\.org|mybatis\.org|springframework\.org|xmlns\.jcp\.org|java\.sun\.com|jakarta\.ee|github\.com|golang\.org|gopkg\.in|example\.com|example\.org|example\.net|example\.test|example\.invalid)(?:/[^\s"'<>]*)?"#,
    )
    .unwrap()
});

static RE_WORD_TOKEN: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Za-z][A-Za-z0-9_]*\b").unwrap());

static RE_DOTTED_FQCN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_-]*){2,}$").unwrap());

static RE_ROUTE_PATH: Lazy<Regex> = Lazy::new(|| Regex::new(r"^/[A-Za-z0-9_./{}-]+$").unwrap());

static RE_GO_MODULE_PATH: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[a-z0-9.-]+/[A-Za-z0-9._/-]+$").unwrap());

/// Supplemental offline vocabulary for framework/ecosystem/SQL/config/general-English plumbing
/// terms that are guaranteed NOT to be proprietary company/business vocabulary.
static AUDIT_KNOWN_TECH_AND_ENGLISH: Lazy<BTreeSet<&'static str>> = Lazy::new(|| {
    [
        // CoSVeil internal markers & safe RFC domains
        "cosveil", "redacted", "masked", "placeholder", "baseline", "example", "invalid",
        "workspace", "comment", "comments", "stripped", "anonymized", "shadow", "veil",
        "untouched", "salary", "payment", "repay", "display", "iterate", "strategy", "nullable",
        "autoconfigure", "boot", "neg", "alert", "alerts", "username", "notify", "listen",
        // Java / JVM / Spring / MyBatis / Maven / Lombok / SLF4J / Hibernate / Jackson / JUnit
        "java", "javax", "jakarta", "jdk", "jvm", "maven", "gradle", "pom", "jar", "war",
        "spring", "springboot", "springframework", "starter", "actuator", "servlet", "tomcat",
        "undertow", "netty", "jetty", "mybatis", "ibatis", "hibernate", "lombok", "projectlombok",
        "slf4j", "logback", "log4j", "qos", "fasterxml", "jackson", "databind", "gson", "guava",
        "google", "apache", "commons", "junit", "jupiter", "mockito", "assertj", "hamcrest",
        "swagger", "openapi", "micrometer", "opentelemetry", "flyway", "liquibase", "hikari",
        "hikaricp", "druid", "c3p0", "jdbc", "jndi", "jpa", "jta", "jms", "jmx", "beans",
        "autowired", "inject", "qualifier", "component", "restcontroller", "controlleradvice",
        "requestmapping", "getmapping", "postmapping", "putmapping", "deletemapping",
        "patchmapping", "pathvariable", "requestparam", "requestbody", "responsebody",
        "responseentity", "httpstatus", "mediatype", "transactional", "entity", "column",
        "generatedvalue", "idclass", "manytoone", "onetomany", "joincolumn", "embedded",
        "serializable", "comparable", "iterable", "collection", "collections", "arraylist",
        "hashmap", "linkedhashmap", "treemap", "hashset", "treeset", "concurrenthashmap",
        "bigdecimal", "biginteger", "localdate", "localdatetime", "localtime", "zoneddatetime",
        "offsetdatetime", "instant", "duration", "period", "uuid", "optional", "stream",
        "collectors", "predicate", "function", "supplier", "consumer", "bifunction", "runnable",
        "callable", "future", "completablefuture", "executor", "executorservice", "thread",
        "atomicinteger", "atomiclong", "atomicboolean", "atomicreference", "loggerfactory",
        "runtimeexception", "illegalargumentexception", "illegalstateexception",
        "nullpointerexception", "ioexception", "sqlexception", "nosuchelementexception",
        "unsupportedoperationexception", "getter", "setter", "builder", "noargsconstructor",
        "allargsconstructor", "requiredargsconstructor", "tostring", "equalsandhashcode",
        "resultmap", "resulttype", "parametertype", "jdbctype", "foreach", "choose", "otherwise",
        "refid", "usegeneratedkeys", "keyproperty", "keycolumn", "mybatisconfig", "datasource",
        "driverclassname", "classpath", "xmlns", "xsi", "xsd", "dtd", "schemalocation",
        "xmlschema", "packaging", "dependencies", "dependency", "repositories", "repository",
        "properties", "plugins", "plugin", "artifact", "artifactid", "groupid", "modelversion",
        "compiler", "encoding", "provided", "runtime", "compile", "scope", "optional", "exclusions",
        "exclusion", "profiles", "profile", "releases", "snapshots",
        // Go stdlib & common ecosystem
        "golang", "gopkg", "github", "gitlab", "bitbucket", "uber", "zap", "logrus", "gin",
        "gonic", "echo", "fiber", "chi", "mux", "gorilla", "gorm", "sqlx", "pgx", "cobra",
        "viper", "protobuf", "proto", "grpc", "sigs", "k8s", "kubernetes", "docker", "helm",
        "terraform", "strconv", "filepath", "bufio", "ioutil", "reflect", "regexp", "atomic",
        "httptest", "httputil", "pprof", "syslog", "x509", "pkix", "asn1", "gob", "mime",
        "multipart", "cookiejar", "netip", "crypto", "cipher", "subtle", "rand", "math", "sort",
        "slices", "maps", "cmp", "iter", "slog", "testing", "syscall", "unsafe", "embed",
        "responsewriter", "servemux", "handlerfunc", "roundtripper", "rwmutex", "waitgroup",
        "errgroup", "sprintf", "fprintf", "printf", "println", "errorf", "sscanf", "fprintln",
        "unmarshal", "marshal", "newencoder", "newdecoder", "newreader", "newwriter", "newbuffer",
        "newrequest", "listenandserve", "writeheader", "statusok", "statuscreated",
        "statusbadrequest", "statusunauthorized", "statusforbidden", "statusnotfound",
        "statusmethodnotallowed", "statusconflict", "statusinternalservererror",
        "methodget", "methodpost", "methodput", "methoddelete", "methodpatch",
        "withtimeout", "withcancel", "withdeadline", "withvalue", "background", "todo",
        "trimspace", "tolower", "toupper", "hasprefix", "hassuffix", "equalfold",
        "querycontext", "execcontext", "queryrowcontext", "preparecontext", "begintx",
        "errnorows", "norows", "indirect", "retract", "toolchain", "require", "exclude", "replace",
        // Databases, SQL, protocols, formats & infra
        "postgres", "postgresql", "mysql", "mariadb", "sqlite", "oracle", "mssql", "sqlserver",
        "mongodb", "redis", "memcached", "kafka", "rabbitmq", "nats", "pulsar", "elasticsearch",
        "opensearch", "clickhouse", "cassandra", "dynamodb", "snowflake", "bigquery",
        "prometheus", "grafana", "jaeger", "zipkin", "sentry", "datadog",
        "sslmode", "charset", "collation", "timezone", "utc", "gmt", "iso", "rfc",
        "varchar", "nvarchar", "nchar", "bigint", "smallint", "tinyint", "mediumint",
        "bigserial", "smallserial", "serial", "timestamptz", "datetime", "clob", "blob",
        "bytea", "jsonb", "inet", "cidr", "macaddr", "autoincrement", "innodb", "utf", "utf8",
        "utf8mb4", "ascii", "latin1", "varbinary", "numeric", "decimal", "boolean", "integer",
        "primary", "foreign", "references", "constraint", "cascade", "unique", "distinct",
        "coalesce", "ilike", "truncate", "rollback", "commit", "ascending", "descending",
        "asc", "desc", "inner", "outer", "cross", "union", "having", "values", "into",
        "http", "https", "rest", "rpc", "tcp", "udp", "tls", "ssl", "ssh", "dns", "smtp",
        "imap", "ftp", "sftp", "cors", "csrf", "oauth", "oidc", "saml", "ldap", "rbac",
        "authn", "authz", "jwt", "hmac", "sha", "md5", "aes", "rsa", "ecdsa", "ed25519", "pem",
        "json", "yaml", "yml", "toml", "xml", "html", "css", "csv", "tsv", "ini", "conf",
        "props", "env", "sql", "nosql", "orm", "ddl", "dml", "dao", "dto", "pojo", "api",
        "sdk", "cli", "gui", "tui", "url", "uri", "urn", "regex", "glob", "hex", "base64",
        "gzip", "zlib", "cron", "ttl", "lru", "fifo", "lifo", "ulid", "nanoid", "ipv4", "ipv6",
        "localhost", "loopback", "webhook", "webhooks", "checksum", "checksums", "middleware",
        "middlewares", "endpoint", "endpoints", "upstream", "downstream", "healthcheck",
        "heartbeat", "backoff", "idempotent", "oncall", "sre", "devops", "prod", "production",
        "staging", "stg", "dev", "uat",
        // Common programming abbreviations (3+ chars)
        "addr", "dsn", "conn", "conns", "ctx", "req", "res", "resp", "srv", "svc", "cfg",
        "opts", "opt", "param", "params", "attr", "attrs", "prop", "props", "spec", "specs",
        "impl", "util", "utils", "misc", "info", "meta", "stat", "stats", "perf", "auth",
        "perm", "perms", "cert", "certs", "cred", "creds", "pwd", "passwd", "usr", "acct",
        "accts", "org", "orgs", "dept", "depts", "grp", "grps", "cat", "cats", "sub", "subs",
        "min", "max", "avg", "sum", "cnt", "idx", "pos", "off", "len", "cap", "lim", "qty",
        "amt", "num", "seq", "ver", "rev", "sec", "secs", "hrs", "mins", "days", "wks", "mos",
        "yrs", "prev", "curr", "orig", "dest", "dst", "src", "tmp", "temp", "bak", "raw",
        "fmt", "str", "int", "flt", "dbl", "dec", "chr", "bool", "obj", "arr", "vec", "lst",
        "tbl", "col", "cols", "rec", "recs", "doc", "docs", "msg", "msgs", "err", "errs",
        "warn", "dbg", "trc", "evt", "evts", "cmd", "cmds", "job", "jobs", "tsk", "wrk",
        "proc", "thr", "pid", "uid", "gid", "sid", "tid", "rid", "cid", "mid", "kid", "eid",
        "vid", "oid", "buf", "ptr", "ref", "val", "vals", "var", "vars", "arg", "args",
        "pkg", "mod", "dir", "bin", "lib", "exec", "eval", "init", "func", "log", "logs",
        // General English & standard programming vocabulary (strictly non-proprietary)
        "the", "and", "for", "with", "without", "from", "into", "onto", "over", "under",
        "this", "that", "these", "those", "are", "was", "were", "has", "have", "had", "been",
        "being", "can", "cannot", "may", "might", "must", "shall", "should", "will", "would",
        "not", "all", "any", "each", "every", "some", "none", "both", "either", "neither",
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "non", "yes", "true", "false", "null", "nil", "void", "unit", "never", "self", "super",
        "before", "after", "during", "while", "when", "where", "which", "who", "whom", "whose",
        "what", "why", "how", "then", "than", "else", "only", "also", "already", "still",
        "just", "very", "more", "most", "less", "least", "much", "many", "few", "several",
        "other", "another", "same", "such", "here", "there", "above", "below", "between",
        "among", "through", "across", "about", "around", "against", "within", "along",
        "empty", "blank", "missing", "invalid", "valid", "illegal", "legal", "bad", "good",
        "failed", "fail", "failure", "success", "succeed", "succeeded", "error", "warning",
        "debug", "trace", "fatal", "panic", "fault", "issue", "problem", "bug", "fix",
        "allowed", "allow", "denied", "deny", "forbidden", "unauthorized", "unauthenticated",
        "found", "unknown", "unexpected", "expected", "required", "require", "needed", "need",
        "disabled", "disable", "enabled", "enable", "active", "inactive", "pending", "ready",
        "running", "stopped", "stop", "started", "start", "closed", "close", "open", "opened",
        "done", "complete", "completed", "finished", "finish", "canceled", "cancelled", "cancel",
        "aborted", "abort", "skipped", "skip", "ignored", "ignore", "blocked", "block",
        "created", "create", "updated", "update", "deleted", "delete", "modified", "modify",
        "added", "add", "removed", "remove", "inserted", "insert", "selected", "select",
        "negative", "positive", "greater", "smaller", "equal", "equals", "exact", "approx",
        "big", "small", "large", "tiny", "long", "short", "high", "low", "fast", "slow",
        "first", "last", "next", "previous", "current", "new", "old", "fresh", "stale",
        "clean", "dirty", "simple", "complex", "full", "partial", "total", "net", "gross",
        "base", "basic", "standard", "custom", "default", "common", "shared", "global", "local",
        "public", "private", "protected", "internal", "external", "static", "dynamic", "final",
        "const", "constant", "mutable", "immutable", "readonly", "writable", "readable",
        "abstract", "virtual", "override", "async", "await", "defer", "yield", "return",
        "throw", "throws", "catch", "finally", "try", "begin", "end", "break", "continue",
        "switch", "case", "match", "loop", "range", "step", "next", "iter",
        "get", "set", "put", "post", "patch", "head", "options", "list", "find", "search",
        "query", "fetch", "load", "save", "store", "read", "write", "append", "copy", "move",
        "rename", "clear", "reset", "flush", "sync", "lock", "unlock", "wait", "notify",
        "sleep", "tick", "now", "since", "until", "elapsed", "timeout", "retry", "retries",
        "backoff", "limit", "offset", "page", "pages", "size", "length", "width", "height",
        "depth", "count", "total", "index", "indices", "slice", "chunk", "batch", "batches",
        "queue", "stack", "pool", "ring", "heap", "tree", "graph", "node", "nodes", "edge",
        "leaf", "root", "parent", "child", "children", "path", "paths", "file", "files",
        "directory", "folder", "name", "names", "label", "title", "description", "note", "notes",
        "message", "messages", "reason", "detail", "details", "cause", "context", "level",
        "severity", "priority", "weight", "score", "rate", "ratio", "percent", "percentage",
        "threshold", "factor", "scale", "precision", "round", "floor", "ceil", "abs", "mean",
        "median", "mode", "value", "values", "key", "keys", "pair", "pairs", "entry", "entries",
        "item", "items", "element", "elements", "field", "fields", "column", "columns", "row",
        "rows", "table", "tables", "schema", "database", "record", "records", "object",
        "objects", "model", "models", "type", "types", "kind", "class", "struct", "enum",
        "trait", "interface", "method", "methods", "function", "functions", "handler",
        "handlers", "controller", "controllers", "service", "services", "mapper", "mappers",
        "client", "clients", "server", "servers", "gateway", "router", "interceptor", "adapter",
        "bridge", "factory", "provider", "consumer", "producer", "worker", "runner", "scheduler",
        "manager", "registry", "catalog", "cache", "buffer", "stream", "reader", "writer",
        "scanner", "parser", "lexer", "printer", "formatter", "encoder", "decoder", "serializer",
        "validator", "checker", "auditor", "monitor", "tracker", "reporter", "logger", "helper",
        "helpers", "core", "kernel", "engine", "driver", "module", "package", "bundle",
        "library", "framework", "platform", "system", "app", "application", "project", "config",
        "configuration", "setting", "settings", "option", "parameter", "parameters", "argument",
        "arguments", "flag", "flags", "header", "headers", "body", "payload", "content", "data",
        "metadata", "status", "statuses", "state", "phase", "stage", "task", "work", "event",
        "events", "signal", "action", "command", "request", "requests", "response", "responses",
        "reply", "result", "results", "output", "input", "exception", "diff", "change",
        "changes", "delta", "version", "revision", "release", "snapshot", "branch", "tag",
        "tags", "hash", "digest", "signature", "token", "tokens", "secret", "secrets",
        "password", "passwords", "credential", "credentials", "login", "logout", "session",
        "cookie", "bearer", "role", "roles", "permission", "permissions", "policy", "policies",
        "rule", "rules", "guard", "gate", "check", "checks", "audit", "verify", "validate",
        "validation", "compute", "calculate", "calculation", "normalize", "normalization",
        "format", "parse", "encode", "decode", "serialize", "deserialize", "sanitize", "escape",
        "mask", "unmask", "redact", "strip", "anonymize", "restore", "export", "import", "setup",
        "bootstrap", "migrate", "migration", "migrations", "seed", "fixture", "mock", "stub",
        "fake", "dummy", "sample", "demo", "test", "tests", "suite", "assert", "expect", "host",
        "hostname", "port", "address", "scheme", "domain", "subdomain", "zone", "region",
        "cluster", "instance", "replica", "shard", "partition", "bucket", "topic", "channel",
        "socket", "connection", "connections", "link", "route", "routes", "network", "net",
        "web", "mail", "email", "emails", "user", "users", "admin", "owner", "author", "member",
        "team", "group", "groups", "account", "profile", "code", "codes", "number", "numbers",
        "amount", "amounts", "price", "cost", "fee", "tax", "subtotal", "balance", "credit",
        "debit", "currency", "date", "time", "timestamp", "year", "month", "monthly", "day",
        "daily", "hour", "hourly", "minute", "second", "millisecond", "microsecond",
        "nanosecond", "week", "weekly", "summary", "summaries", "report", "reports", "map",
        "array", "vector", "tuple", "string", "strings", "text", "char", "byte", "bytes",
        "rune", "bit", "bits", "float", "double", "main", "via", "per", "use", "used", "using",
        "make", "made", "run", "call", "send", "sent", "receive", "received", "handle",
        "handled", "process", "processed", "connect", "listen", "serve", "bind", "accept",
        "reject", "replace", "split", "join", "trim", "pad", "wrap", "unwrap", "push", "pop",
        "trigger", "emit", "publish", "subscribe", "broadcast", "redirect", "forward", "proxy",
        "filter", "order", "exists", "like", "cast", "convert", "auto", "increment", "identity",
        "generated", "always", "stored", "collate", "binary", "browse", "sync", "check",
    ]
    .into_iter()
    .collect()
});

#[derive(Debug, Clone)]
struct UnknownVocabHit {
    first_file: String,
    first_line: usize,
    first_snippet: String,
    count: usize,
}

/// Run the offline privacy gate against `opts.shadow_dir` with default hardened settings
/// (opaque binaries blocked unless approved; raw snippets redacted by default).
pub fn run_audit(opts: &AuditOptions) -> Result<AuditReport> {
    run_audit_with_options(opts, &AuditExtraOptions::default())
}

/// Run the offline privacy gate against `opts.shadow_dir` with explicit opaque-binary and
/// snippet-disclosure options.
pub fn run_audit_with_options(
    opts: &AuditOptions,
    extra: &AuditExtraOptions,
) -> Result<AuditReport> {
    audit_inspection(opts, extra, false, None).map(|(report, _)| report)
}

/// Private certificate data. Never serialize these literal values into a report.
/// The ordinary audit API and its text/JSON schema stay unchanged.
#[derive(Default)]
pub(crate) struct Coverage {
    pub opaque_skipped: usize,
    label_exclusions: Option<BTreeSet<String>>,
}

impl Coverage {
    fn exclude(&mut self, literal: &str) {
        if let Some(set) = &mut self.label_exclusions {
            crate::lang::literals::visit_spellings(literal, |value| {
                if !value.is_empty() {
                    set.insert(value.to_lowercase());
                }
            });
        }
    }

    pub(crate) fn private_label(&self, label: &str) -> bool {
        let name = label.to_lowercase();
        self.label_exclusions.as_ref().map_or(false, |values| values.iter().any(|v| name.contains(v)))
            || !crate::l1::detect_l1_matches(label, &Config::default()).is_empty()
    }
}

pub(crate) fn audit_inspection(
    opts: &AuditOptions,
    extra: &AuditExtraOptions,
    protect_labels: bool,
    handoff_repo: Option<&Path>,
) -> Result<(AuditReport, Coverage)> {
    let mut coverage = Coverage {
        opaque_skipped: 0,
        label_exclusions: if protect_labels { Some(BTreeSet::new()) } else { None },
    };
    if !opts.shadow_dir.exists() {
        return Err(CosveilError::Config(format!(
            "audit target '{}' does not exist or is not a directory",
            opts.shadow_dir.display()
        )));
    }
    if is_symlink_or_reparse(&opts.shadow_dir)? {
        let mut findings = vec![AuditFinding {
            severity: Severity::Critical,
            category: FindingCategory::Symlink,
            file: ".".to_string(),
            line: 0,
            snippet: safe_snippet(&opts.shadow_dir.display().to_string(), extra.show_snippets),
            message: "Audit target directory is a symlink or reparse point (not followed)"
                .to_string(),
        }];
        let risk_score = compute_risk_score(&findings);
        findings.shrink_to_fit();
        return Ok((AuditReport {
            target_dir: opts.shadow_dir.clone(),
            files_scanned: 0,
            findings,
            unknown_vocabulary: BTreeSet::new(),
            risk_score,
            passed: false,
        }, coverage));
    }
    if !opts.shadow_dir.is_dir() {
        return Err(CosveilError::Config(format!(
            "audit target '{}' does not exist or is not a directory",
            opts.shadow_dir.display()
        )));
    }

    let mut config = match &opts.config_path {
        Some(p) => Config::load_from_path(p)?,
        None => Config::default(),
    };

    let mut vocab = AuditVocabulary::default();
    vocab.originals.extend(config.force_anonymize_stems.iter().cloned());
    vocab.originals.extend(config.stem_glossary.keys().cloned());
    // An explicit vault is a caller-selected path, including every ancestor as
    // supplied. A handoff's implicit vault is relative to its verified original
    // checkout; do not require access to directories above that checkout.
    let vault = match (&opts.vault_path, handoff_repo) {
        (Some(path), _) => Some(Vault::load_from_path(path)?),
        (None, Some(repo)) => Some(Vault::load(repo)?),
        (None, None) => None,
    };
    let infer_manifest_dependencies = vault.is_none();
    if let Some(vault) = vault {
        config
            .audit
            .allowed_unknown_words
            .extend(vault.dependency_words.iter().cloned());
        config
            .internal_go_modules
            .extend(vault.go_internal_prefixes.iter().cloned());
        for entry in vault.stem_entries.values() {
            if !vault.forward_protected.contains(&entry.original) {
                vocab.originals.insert(entry.original.clone());
                vocab.originals.extend(entry.original_plural.iter().cloned());
            }
            vocab.aliases.insert(entry.fake.to_ascii_lowercase());
            vocab.aliases.insert(entry.fake_plural.to_ascii_lowercase());
        }
        for fake in vault.l3_symbols.reverse.keys() {
            vocab.aliases.insert(fake.to_ascii_lowercase());
        }
    }

    let approved_exts: BTreeSet<String> = extra
        .allow_opaque_exts
        .iter()
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect();

    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut unknown_hits: BTreeMap<String, UnknownVocabHit> = BTreeMap::new();
    let mut files_scanned: usize = 0;

    if config.audit.check_unknown_vocab {
        // Identify every visible module BEFORE inspecting imports, independent of
        // walk order. Shadow declarations can only narrow external import exemptions.
        let mut manifest_walk = WalkDir::new(&opts.shadow_dir)
            .follow_links(false)
            .into_iter();
        while let Some(next) = manifest_walk.next() {
            let entry = next.map_err(|e| {
                CosveilError::Other(format!("cannot inspect Go module ownership: {}", e))
            })?;
            if entry.depth() == 0 {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy();
            let meta = fs::symlink_metadata(path).map_err(|e| CosveilError::io(path, e))?;
            if metadata_is_symlink_or_reparse(&meta)
                || name.eq_ignore_ascii_case(".git")
                || name.eq_ignore_ascii_case(".cosveil")
            {
                if entry.file_type().is_dir() {
                    manifest_walk.skip_current_dir();
                }
                continue;
            }
            if meta.is_file() && LanguageKind::from_path(path) == LanguageKind::Proto {
                config.audit.allowed_unknown_words.extend(lang::proto::GENERATOR_WORDS.iter().map(|w| w.to_string()));
            }
            if meta.is_file() && name.eq_ignore_ascii_case("go.mod") {
                let bytes = fs::read(path).map_err(|e| CosveilError::io(path, e))?;
                if let Some(source) = decode_text_utf8_or_utf16(&bytes) {
                    config
                        .internal_go_modules
                        .extend(lang::go::module_prefixes(&source));
                }
            }
        }
    }
    let mut manifest_inputs = Vec::new();
    // S2: Walk the ENTIRE shadow directory independently of `.gitignore` and `config.ignore_patterns`
    // so gitignored directories/files inside the handoff tree are NEVER silently skipped!
    let mut walker = WalkDir::new(&opts.shadow_dir)
        .follow_links(false)
        .sort_by(|a, b| a.file_name().cmp(b.file_name()))
        .into_iter();

    while let Some(next_entry) = walker.next() {
        let entry = match next_entry {
            Ok(e) => e,
            Err(err) => {
                let path = err.path().map(|p| p.to_path_buf());
                return Err(CosveilError::Io {
                    path,
                    source: err.into_io_error().unwrap_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::Other, "walkdir error")
                    }),
                });
            }
        };

        let abs_path = entry.path();
        if abs_path == opts.shadow_dir {
            continue;
        }

        let rel_path = match abs_path.strip_prefix(&opts.shadow_dir) {
            Ok(p) => p.to_path_buf(),
            Err(_) => continue,
        };
        let rel_posix = normalize_rel_path(&rel_path);
        if rel_posix.is_empty() {
            continue;
        }

        // S2: Detect symlinks / Windows NTFS reparse points without following them!
        let sym_meta = fs::symlink_metadata(abs_path).map_err(|e| CosveilError::io(abs_path, e))?;
        if metadata_is_symlink_or_reparse(&sym_meta) {
            findings.push(AuditFinding {
                severity: Severity::Critical,
                category: FindingCategory::Symlink,
                file: rel_posix.clone(),
                line: 0,
                snippet: safe_snippet(&rel_posix, extra.show_snippets),
                message: "Symlink or reparse point detected inside shadow workspace (not followed)"
                    .to_string(),
            });
            if sym_meta.is_dir() || entry.file_type().is_dir() {
                walker.skip_current_dir();
            }
            continue;
        }

        let is_dir = sym_meta.is_dir();
        let file_name_lower = rel_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        // Root `.git` is audited separately in S7 below; skip descending via WalkDir.
        if rel_posix == ".git" {
            if is_dir {
                walker.skip_current_dir();
            } else {
                // Root `.git` gitlink file pointing to an external repository.
                findings.push(AuditFinding {
                    severity: Severity::Critical,
                    category: FindingCategory::GitHistoryLeak,
                    file: rel_posix.clone(),
                    line: 0,
                    snippet: safe_snippet(&rel_posix, extra.show_snippets),
                    message:
                        "Root '.git' is a gitlink file rather than an isolated baseline repository"
                            .to_string(),
                });
            }
            continue;
        }

        // S7: Flag ANY nested `.git` directory or gitlink file anywhere below root as Critical!
        if file_name_lower == ".git" {
            findings.push(AuditFinding {
                severity: Severity::Critical,
                category: FindingCategory::GitHistoryLeak,
                file: rel_posix.clone(),
                line: 0,
                snippet: safe_snippet(&rel_posix, extra.show_snippets),
                message: "Nested '.git' directory or gitlink found inside shadow workspace"
                    .to_string(),
            });
            if is_dir {
                walker.skip_current_dir();
            }
            continue;
        }

        // === CATEGORY 1: VAULT / METADATA LEAKAGE ===
        let is_cosveil_path = has_path_segment(&rel_posix, COSVEIL_DIR);
        if is_dir && (rel_posix == COSVEIL_DIR || rel_posix.ends_with(&format!("/{}", COSVEIL_DIR)))
        {
            findings.push(AuditFinding {
                severity: Severity::Critical,
                category: FindingCategory::VaultLeak,
                file: rel_posix.clone(),
                line: 0,
                snippet: safe_snippet(&format!("{}/", COSVEIL_DIR), extra.show_snippets),
                message: "CoSVeil metadata directory '.cosveil/' leaked into shadow workspace"
                    .to_string(),
            });
            continue;
        }

        if is_cosveil_path {
            if sym_meta.is_file() {
                findings.push(AuditFinding {
                    severity: Severity::Critical,
                    category: FindingCategory::VaultLeak,
                    file: rel_posix.clone(),
                    line: 0,
                    snippet: safe_snippet(&rel_posix, extra.show_snippets),
                    message: format!(
                        "CoSVeil metadata file '{}' leaked inside shadow workspace",
                        rel_posix
                    ),
                });
            }
            continue;
        }

        if sym_meta.is_file()
            && (file_name_lower == VAULT_FILE || file_name_lower == SHADOW_STATE_FILE)
        {
            findings.push(AuditFinding {
                severity: Severity::Critical,
                category: FindingCategory::VaultLeak,
                file: rel_posix.clone(),
                line: 0,
                snippet: safe_snippet(&file_name_lower, extra.show_snippets),
                message: format!(
                    "CoSVeil vault/state metadata file '{}' leaked into shadow workspace",
                    rel_posix
                ),
            });
            continue;
        }

        // Flag non-ASCII / CJK directory names and filenames (e.g. `docs/薪酬说明.md`).
        if config.audit.check_non_ascii {
            let own_name = rel_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&rel_posix);
            if own_name.chars().any(|c| !c.is_ascii()) {
                findings.push(AuditFinding {
                    severity: Severity::High,
                    category: FindingCategory::NonAsciiText,
                    file: rel_posix.clone(),
                    line: 0,
                    snippet: safe_snippet(&rel_posix, extra.show_snippets),
                    message: "Non-ASCII / CJK path or filename detected".to_string(),
                });
            }
        }

        if is_dir {
            continue;
        }
        if !sym_meta.is_file() {
            coverage.opaque_skipped += 1;
            findings.push(AuditFinding {
                severity: Severity::High,
                category: FindingCategory::OpaqueBinary,
                file: rel_posix.clone(),
                line: 0,
                snippet: safe_snippet(&rel_posix, extra.show_snippets),
                message: "Special filesystem entry is not an inspectable regular file".into(),
            });
            continue;
        }

        let bytes = fs::read(abs_path).map_err(|e| CosveilError::io(abs_path, e))?;
        let by_ext = LanguageKind::from_path(&rel_path);

        // S3: Decode UTF-8 (with/without BOM) and UTF-16 LE/BE text files.
        // Remaining opaque/binary files are NOT counted as cleanly scanned and are flagged as
        // `FindingCategory::OpaqueBinary` unless explicitly approved via `--allow-opaque-ext`.
        // Fingerprint decoded bytes before the opaque-extension policy: renaming a vault
        // must never turn an identifiable private document into an approved binary.
        let decoded = decode_text_utf8_or_utf16(&bytes);
        if let Some(content) = decoded.as_ref().filter(|text| crate::vault::contains_private_metadata(text))
        {
            files_scanned += 1;
            findings.push(AuditFinding {
                severity: Severity::Critical,
                category: FindingCategory::VaultLeak,
                file: rel_posix.clone(),
                line: 1,
                snippet: safe_snippet(content.lines().next().unwrap_or(""), extra.show_snippets),
                message: "File contains CoSVeil vault or shadow-state schema metadata"
                    .to_string(),
            });
            continue;
        }

        let decoded = decoded.filter(|_| by_ext != LanguageKind::Binary);
        let content = match decoded {
            Some(text) => text,
            None => {
                coverage.opaque_skipped += 1;
                let ext = rel_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
                    .unwrap_or_default();
                if ext.is_empty() || !approved_exts.contains(&ext) {
                    let hint = if ext.is_empty() {
                        "exclude it from the shadow workspace".to_string()
                    } else {
                        format!("exclude it or approve via `--allow-opaque-ext {}`", ext)
                    };
                    findings.push(AuditFinding {
                        severity: Severity::High,
                        category: FindingCategory::OpaqueBinary,
                        file: rel_posix.clone(),
                        line: 0,
                        snippet: safe_snippet(&rel_posix, extra.show_snippets),
                        message: format!("Opaque binary file was not inspected ({})", hint),
                    });
                }
                continue;
            }
        };

        if infer_manifest_dependencies
            && (matches!(file_name_lower.as_str(), "pom.xml" | "go.mod")
                || lang::python::manifest::filename(&rel_path))
        {
            manifest_inputs.push((rel_path.to_path_buf(), content.clone()));
        }
        files_scanned += 1;

        scan_file_content(
            &rel_posix,
            &rel_path,
            by_ext,
            &content,
            &config,
            &vocab,
            extra.show_snippets,
            &mut findings,
            &mut unknown_hits,
            &mut coverage,
        );
    }

    // S7: Audit root `<shadow-dir>/.git` history if present (and not a symlink).
    let root_git = opts.shadow_dir.join(".git");
    if root_git.is_dir() && !is_symlink_or_reparse(&root_git)? {
        audit_shadow_git_history(
            &opts.shadow_dir,
            &config,
            &vocab,
            extra.show_snippets,
            &approved_exts,
            &mut findings,
            &mut coverage,
        )?;
    }

    // Without a trusted vault, a shadow manifest may corroborate known libraries,
    // but must never whitelist an arbitrary private word supplied by the shadow itself.
    let standalone = crate::discovery::discover(&manifest_inputs, &config).dependencies;
    let mut unknown_vocabulary = BTreeSet::new();
    for (word, hit) in unknown_hits {
        if standalone.contains(&word) && crate::discovery::known_oss_word(&word) {continue;}

        unknown_vocabulary.insert(word.clone());
        findings.push(AuditFinding {
            severity: Severity::Medium,
            category: FindingCategory::UnknownVocabulary,
            file: hit.first_file,
            line: hit.first_line,
            snippet: hit.first_snippet,
            message: format!(
                "Unrecognized vocabulary token '{}' (occurrences: {})",
                word, hit.count
            ),
        });
    }

    findings.sort_by(|a, b| {
        Reverse(a.severity)
            .cmp(&Reverse(b.severity))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.message.cmp(&b.message))
    });

    let risk_score = compute_risk_score(&findings);
    let passed = findings.is_empty();

    Ok((AuditReport {
        target_dir: opts.shadow_dir.clone(),
        files_scanned,
        findings,
        unknown_vocabulary,
        risk_score,
        passed,
    }, coverage))
}

#[derive(Default)]
struct AuditVocabulary {
    aliases: BTreeSet<String>,
    originals: BTreeSet<String>,
}

/// S7: Inspect shadow `.git` history using strictly isolated git commands (S9):
/// - Verifies every commit's author and committer identity is strictly
///   `CoSVeil Baseline <baseline@example.invalid>`.
/// - Flags any `.cosveil/`, `vault.json`, or `shadow-state.json` path ever committed in history.
/// - Scans complete historical blobs and commit messages for secrets, credentials, PII/infra, and CJK text so
///   credentials committed and later deleted in shadow history cannot pass audit.
fn audit_shadow_git_history(
    shadow_dir: &Path,
    config: &Config,
    vocab: &AuditVocabulary,
    show_snippets: bool,
    approved_exts: &BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
    coverage: &mut Coverage,
) -> Result<()> {
    let iso = IsolatedGitEnv::new()?;

    let git = shadow_dir.join(".git");
    let invalid = |message: &str| AuditFinding {
        severity: Severity::High,
        category: FindingCategory::GitHistoryLeak,
        file: ".git".into(),
        line: 0,
        snippet: safe_snippet(".git", show_snippets),
        message: message.to_owned(),
    };
    if crate::init::validate_shadow_git(shadow_dir, &iso).is_err() {
        findings.push(invalid(
            "Unsafe or unreadable shadow Git metadata; history was not inspected",
        ));
        return Ok(());
    }
    let head = iso
        .command(shadow_dir)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map_err(|e| CosveilError::io(&git, e))?;
    if !head.status.success() {
        findings.push(invalid("Unable to verify shadow Git HEAD"));
        return Ok(());
    }

    // 1. Verify author and committer name/email for EVERY commit across all refs.
    let ident_out = iso
        .command(shadow_dir)
        .args([
            "log",
            "--all",
            "--reflog",
            "--format=%H\x1f%an\x1f%ae\x1f%cn\x1f%ce",
        ])
        .output()
        .map_err(|e| CosveilError::Git(format!("failed to inspect shadow git log: {}", e)))?;

    if !ident_out.status.success() {
        findings.push(AuditFinding {
            severity: Severity::High,
            category: FindingCategory::GitHistoryLeak,
            file: ".git".to_string(),
            line: 0,
            snippet: safe_snippet(".git", show_snippets),
            message: "Unable to verify shadow '.git' commit history (fail-closed)".to_string(),
        });
        return Ok(());
    }

    let ident_text = String::from_utf8_lossy(&ident_out.stdout);
    let mut commits = BTreeSet::new();
    for line in ident_text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\x1f').collect();
        if parts.len() != 5 {
            findings.push(invalid("Malformed Git identity record"));
            continue;
        }
        let sha = parts[0].trim();
        if !matches!(sha.len(), 40 | 64) || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
            findings.push(invalid("Malformed Git commit identity"));
            continue;
        }
        commits.insert(sha);
        let short = &sha[..12];
        let (an, ae, cn, ce) = (parts[1], parts[2], parts[3], parts[4]);
        if an != "CoSVeil Baseline"
            || ae != "baseline@example.invalid"
            || cn != "CoSVeil Baseline"
            || ce != "baseline@example.invalid"
        {
            for value in [an, ae, cn, ce] { coverage.exclude(value); }
            findings.push(AuditFinding {
                severity: Severity::High,
                category: FindingCategory::GitHistoryLeak,
                file: ".git".to_string(),
                line: 0,
                snippet: safe_snippet(&format!("{} <{}> / {} <{}>", an, ae, cn, ce), show_snippets),
                message: format!(
                    "Shadow git commit {} has non-baseline author or committer identity",
                    short
                ),
            });
        }
    }

    // Read actual blobs, not rendered patches: Git suppresses binary/UTF-16 content and
    // attributes can suppress text diffs. Keep Git paths NUL-delimited and never checkout.
    let mut blobs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for sha in commits {
        let out = iso
            .command(shadow_dir)
            .args(["ls-tree", "-rz", "--full-tree", sha])
            .output()
            .map_err(|e| CosveilError::io(&git, e))?;
        if !out.status.success() {
            findings.push(invalid("Cannot read a historical Git tree"));
            return Ok(());
        }
        for row in out.stdout.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let (header, path) = match std::str::from_utf8(row)
                .ok()
                .and_then(|r| r.split_once('\t'))
            {
                Some(p) => p,
                None => {
                    findings.push(invalid("Uninspectable historical path"));
                    continue;
                }
            };
            let fields: Vec<_> = header.split(' ').collect();
            if fields.len() != 3
                || !matches!(fields[0], "100644" | "100755")
                || fields[1] != "blob"
                || !matches!(fields[2].len(), 40 | 64)
                || !fields[2].bytes().all(|c| c.is_ascii_hexdigit())
            {
                findings.push(invalid("Historical Git link or unsupported tree entry"));
                continue;
            }
            let name = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
            if has_path_segment(path, COSVEIL_DIR)
                || name == VAULT_FILE
                || name == SHADOW_STATE_FILE
                || (config.audit.check_non_ascii && !path.is_ascii())
            {
                findings.push(invalid(
                    "Metadata or non-ASCII path found in a historical Git tree",
                ));
                continue;
            }
            blobs
                .entry(fields[2].to_owned())
                .or_default()
                .insert(path.to_owned());
        }
    }

    let messages = iso
        .command(shadow_dir)
        .args(["log", "--all", "--reflog", "HEAD", "-z", "--format=%B"])
        .output()
        .map_err(|e| CosveilError::io(&git, e))?;
    if !messages.status.success() {
        findings.push(invalid("Cannot inspect Git commit messages"));
        return Ok(());
    }
    for msg in messages.stdout.split(|b| *b == 0).filter(|m| !m.is_empty()) {
        match std::str::from_utf8(msg) {
            Ok(text) => scan_history_text(
                "commit-message",
                text,
                config,
                vocab,
                show_snippets,
                findings,
                coverage,
            ),
            Err(_) => findings.push(invalid("Uninspectable Git commit message")),
        }
    }

    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
    let mut ids = tempfile::tempfile()?;
    for id in blobs.keys() {
        writeln!(ids, "{}", id)?;
    }
    ids.seek(SeekFrom::Start(0))?;
    let mut child = iso
        .command(shadow_dir)
        .args(["cat-file", "--batch"])
        .stdin(ids)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| CosveilError::io(&git, e))?;
    let mut stream = BufReader::new(child.stdout.take().unwrap());
    let read = (|| -> Result<()> {
        for (id, paths) in blobs {
            let mut header = String::new();
            stream.read_line(&mut header)?;
            let mut parts = header.split_whitespace();
            if parts.next() != Some(id.as_str()) || parts.next() != Some("blob") {
                return Err(CosveilError::Git("Incomplete Git object stream".into()));
            }
            let len = parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| CosveilError::Git("Invalid Git object size".into()))?;
            let mut bytes = Vec::new();
            let count = stream.by_ref().take(len).read_to_end(&mut bytes)?;
            let mut lf = [0];
            stream.read_exact(&mut lf)?;
            if count as u64 != len || lf != [b'\n'] {
                return Err(CosveilError::Git("Truncated Git object".into()));
            }
            for path in paths {
                let file = Path::new(&path);
                let decoded = decode_text_utf8_or_utf16(&bytes);
                if decoded.as_ref().map_or(false, |text| crate::vault::contains_private_metadata(text)) {
                    findings.push(invalid("Vault or shadow state found in historical Git blob"));
                    continue;
                }
                if let Some(text) = decoded.filter(|_| LanguageKind::from_path(file) != LanguageKind::Binary) {
                    scan_history_text(
                        &path,
                        &text,
                        config,
                        vocab,
                        show_snippets,
                        findings,
                        coverage,
                    );
                } else if !file
                    .extension()
                    .and_then(|s| s.to_str())
                    .map_or(false, |e| approved_exts.contains(&e.to_ascii_lowercase()))
                {
                    findings.push(invalid("Unapproved opaque file in historical Git tree"));
                }
            }
        }
        Ok(())
    })();
    drop(stream);
    let status = child.wait()?;
    if read.is_err() || !status.success() {
        findings.push(invalid("Could not inspect all historical Git objects"));
    }
    Ok(())
}

fn scan_history_text(
    path: &str,
    text: &str,
    config: &Config,
    known: &AuditVocabulary,
    snippets: bool,
    findings: &mut Vec<AuditFinding>,
    coverage: &mut Coverage,
) {
    let mut hits = Vec::new();
    scan_file_content(
        path,
        Path::new(path),
        LanguageKind::from_path(Path::new(path)),
        text,
        config,
        known,
        snippets,
        &mut hits,
        &mut BTreeMap::new(),
        coverage,
    );
    for mut hit in hits {
        hit.message = format!(
            "Sensitive content ({}) detected in shadow Git history",
            hit.category
        );
        hit.category = FindingCategory::GitHistoryLeak;
        hit.file = format!(".git:{}", path);
        findings.push(hit);
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_file_content(
    rel_posix: &str,
    rel_path: &Path,
    kind: LanguageKind,
    content: &str,
    config: &Config,
    vocab: &AuditVocabulary,
    show_snippets: bool,
    findings: &mut Vec<AuditFinding>,
    unknown_hits: &mut BTreeMap<String, UnknownVocabHit>,
    coverage: &mut Coverage,
) {
    let mut file_known_words: BTreeSet<String> = BTreeSet::new();
    let mut in_go_import_block = false;
    let file_name_lower = rel_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let skip_unknown_vocab_file = matches!(
        file_name_lower.as_str(),
        ".gitignore" | ".gitattributes" | ".dockerignore" | ".editorconfig"
    );

    // Collect multi-line string literal byte spans (Go raw backtick strings & Java text blocks)
    // via the language analyzer so secrets inside multi-line raw strings are scanned per line.
    let mut python_data = None;
    let mut proto_syntax = Vec::new();
    let mut namespaces = Vec::new();
    let multiline_string_spans: Vec<(usize, usize)> = if kind.is_source_code() {
        let analysis = lang::analyze_file(content, rel_path, config);
        if matches!(kind, LanguageKind::Proto | LanguageKind::Java) {
            namespaces = lang::namespace_spans(content, &analysis);
        }
        if kind == LanguageKind::Proto {
            proto_syntax.extend(analysis.tokens.iter().filter(|t| t.protected).map(|t| t.span));
        }
        if kind == LanguageKind::Python {
            if analysis.python_syntax_valid {
                // Keep byte/line coordinates and all names/data, but don't interpret
                // "secret: Annotated[...]" as a credential or "pkg.internal" as a host.
                // Non-ASCII characters anywhere still go through the same audit.
                let mut view: Vec<u8> = content
                    .bytes()
                    .map(|b| {
                        if !b.is_ascii() || matches!(b, b'\r' | b'\n') {
                            b
                        } else {
                            b' '
                        }
                    })
                    .collect();
                let keep = analysis
                    .comments
                    .iter()
                    .map(|s| s.span)
                    .chain(analysis.python_literal_parts.iter().map(|s| s.0))
                    .chain(analysis.tokens.iter().map(|s| s.span));
                for s in keep {
                    view[s.start..s.end].copy_from_slice(&content.as_bytes()[s.start..s.end]);
                }
                python_data = Some(String::from_utf8(view).expect("complete UTF-8 syntax spans"));
            }
            for s in &analysis.protected_identifiers {
                register_known_ident(&mut file_known_words, s);
            }
            for t in analysis
                .tokens
                .iter()
                .filter(|t| t.protected && t.kind == crate::types::SymbolKind::IdentifierRef)
            {
                register_known_ident(&mut file_known_words, &t.text);
            }
        }
        analysis
            .strings
            .into_iter()
            .filter_map(|sp| {
                let s = content.get(sp.span.start..sp.span.end)?;
                if s.contains('\n') || sp.is_raw {
                    Some((sp.span.start, sp.span.end))
                } else {
                    None
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut fallback_in_raw_backtick = false;
    let mut fallback_in_text_block = false;
    let mut byte_offset: usize = 0;

    let fields = crate::l1::data_fields(content, kind);
    let mut field_idx = 0;
    for (idx, raw_line) in split_lines_preserve_offsets(content)
        .into_iter()
        .enumerate()
    {
        let line_no = idx + 1;
        let line_start = byte_offset;
        let line_end = line_start + raw_line.len();
        byte_offset = line_end + 1;

        let line = raw_line.trim_end_matches('\r');
        let snippet = safe_snippet(line.trim(), show_snippets);

        let ast_in_multiline = multiline_string_spans
            .iter()
            .any(|&(s, e)| line_start < e && line_end > s);
        let in_multiline_string =
            ast_in_multiline || fallback_in_raw_backtick || fallback_in_text_block;

        if kind == LanguageKind::Go {
            let backticks = line.bytes().filter(|&b| b == b'`').count();
            if backticks % 2 == 1 {
                fallback_in_raw_backtick = !fallback_in_raw_backtick;
            }
        } else if kind == LanguageKind::Java {
            let triple_quotes = line.matches("\"\"\"").count();
            if triple_quotes % 2 == 1 {
                fallback_in_text_block = !fallback_in_text_block;
            }
        }

        let mut suppressed_spans: Vec<(usize, usize)> = Vec::new();
        let mut line_flagged_secrets: BTreeSet<String> = BTreeSet::new();
        let findings_before = findings.len();

        scan_line_sensitive(
            rel_posix,
            line_no,
            python_data
                .as_ref()
                .map_or(line, |s| &s[line_start..line_start + line.len()]),
            kind,
            in_multiline_string || python_data.is_some(),
            (line_start, &namespaces),
            config,
            show_snippets,
            &mut suppressed_spans,
            &mut line_flagged_secrets,
            findings,
        );

        while field_idx < fields.len() && fields[field_idx].span.end <= line_start {
            field_idx += 1;
        }
        let mut field_hit = false;
        if coverage.label_exclusions.is_some() {
            for value in &line_flagged_secrets { coverage.exclude(value); }
        }
        for &(s, e) in &suppressed_spans {
            coverage.exclude(&line[s..e]);
        }
        for f in fields[field_idx..]
            .iter()
            .take_while(|f| f.span.start < line_end)
        {
            field_hit = true;
            coverage.exclude(&content[f.span.start..f.span.end]);
            let category = if f.password {
                FindingCategory::ConnectionSecret
            } else {
                FindingCategory::HighEntropySecret
            };
            if !findings[findings_before..]
                .iter()
                .any(|hit| hit.category == category)
            {
                findings.push(AuditFinding {
                    severity: Severity::High,
                    category,
                    file: rel_posix.to_owned(),
                    line: line_no,
                    snippet: snippet.clone(),
                    message: "Plaintext credential in structured field".into(),
                });
            }
        }
        let line_has_sensitive_finding = field_hit || findings.len() > findings_before;

        // === CATEGORY 5: UNKNOWN VOCABULARY DIFF ===
        // S4 Nondisclosure: if any sensitive/credential/PII finding fired on this line, do NOT run
        // UnknownVocabulary extraction on this line so no fragment of a secret canary can ever leak
        // into `unknown_vocabulary` or finding messages!
        if !config.audit.check_unknown_vocab
            || skip_unknown_vocab_file
            || line_has_sensitive_finding
        {
            continue;
        }

        let trimmed = line.trim();

        if kind == LanguageKind::Java {
            if let Some(caps) = RE_JAVA_IMPORT.captures(line) {
                if let Some(imp) = caps.get(1) {
                    let imp_path = imp.as_str();
                    if lang::java::is_protected_java_import(imp_path, config) {
                        if let Some(last) = imp_path.rsplit('.').next() {
                            if last != "*" {
                                register_known_ident(&mut file_known_words, last);
                            }
                        }
                        continue;
                    }
                }
            }
        } else if kind == LanguageKind::Go {
            if trimmed.starts_with("import (") || trimmed == "import (" {
                in_go_import_block = true;
                continue;
            }
            if in_go_import_block {
                if trimmed == ")" || trimmed.starts_with(')') {
                    in_go_import_block = false;
                    continue;
                }
                if let Some(caps) = RE_GO_IMPORT_PATH.captures(line) {
                    if let Some(imp) = caps.get(2) {
                        let imp_path = imp.as_str();
                        if lang::go::is_protected_go_import(imp_path, config) {
                            if let Some(alias) = caps.get(1) {
                                register_known_ident(&mut file_known_words, alias.as_str());
                            }
                            if let Some(last) = imp_path.rsplit('/').next() {
                                let pkg_base = last.split('.').next().unwrap_or(last);
                                register_known_ident(&mut file_known_words, pkg_base);
                            }
                            continue;
                        }
                    }
                }
            } else if let Some(caps) = RE_GO_SINGLE_IMPORT.captures(line) {
                if let Some(imp) = caps.get(2) {
                    let imp_path = imp.as_str();
                    if lang::go::is_protected_go_import(imp_path, config) {
                        if let Some(alias) = caps.get(1) {
                            register_known_ident(&mut file_known_words, alias.as_str());
                        }
                        if let Some(last) = imp_path.rsplit('/').next() {
                            let pkg_base = last.split('.').next().unwrap_or(last);
                            register_known_ident(&mut file_known_words, pkg_base);
                        }
                        continue;
                    }
                }
            }
        } else if kind == LanguageKind::GoMod {
            if is_protected_gomod_line(trimmed, config) {
                continue;
            }
        } else if kind == LanguageKind::Xml {
            if trimmed.starts_with("<!DOCTYPE") || trimmed.starts_with("<?xml") {
                continue;
            }
            if let Some(caps) = RE_XML_TAG_TEXT.captures(line) {
                if let Some(coord) = caps.get(1) {
                    if is_protected_maven_coord(coord.as_str(), config) {
                        continue;
                    }
                }
            }
        }

        // Exclude grammar/external import spans only from vocabulary counting. The
        // credential, infrastructure and non-ASCII detectors above still see all bytes.
        for sp in proto_syntax.iter().filter(|s| s.start < line_end && s.end > line_start) {
            suppressed_spans.push((sp.start.saturating_sub(line_start), (sp.end-line_start).min(line.len())));
        }
        let cleaned = mask_spans_with_spaces(line, &suppressed_spans);
        let cleaned = RE_COSVEIL_PLACEHOLDER_INLINE.replace_all(&cleaned, " ");
        let cleaned = RE_SAFE_URL_HOST.replace_all(&cleaned, " ");

        for m in RE_WORD_TOKEN.find_iter(&cleaned) {
            let raw_tok = m.as_str();
            if is_cosveil_l1_placeholder(raw_tok) || is_cosveil_l3_symbol(raw_tok) {
                continue;
            }

            for seg in split_identifier_words(raw_tok) {
                if !is_candidate_unknown_vocab_segment(&seg) {
                    continue;
                }
                // A private binding is affirmative evidence even if its stem is ordinary English.
                // Syntax/foreign imports and sensitive lines were excluded above.
                let recorded = kind == LanguageKind::Proto && (vocab.originals.contains(&seg)
                    || vocab.originals.contains(&stemmer::singularize(&seg).0));
                if !recorded && is_known_audit_word(&seg, config, &vocab.aliases, &file_known_words) {
                    continue;
                }
                let entry = unknown_hits.entry(seg).or_insert_with(|| UnknownVocabHit {
                    first_file: rel_posix.to_string(),
                    first_line: line_no,
                    first_snippet: snippet.clone(),
                    count: 0,
                });
                entry.count += 1;
            }
        }
    }
}

/// Scan a single line for all secret, credential, PII, infrastructure, and non-ASCII findings.
/// Guarantees zero raw secret disclosure in messages and default snippets (S4).
#[allow(clippy::too_many_arguments)]
fn scan_line_sensitive(
    rel_posix: &str,
    line_no: usize,
    line: &str,
    kind: LanguageKind,
    in_multiline_string: bool,
    namespaces: (usize, &[crate::types::Span]),
    config: &Config,
    show_snippets: bool,
    suppressed_spans: &mut Vec<(usize, usize)>,
    line_flagged_secrets: &mut BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let snippet = safe_snippet(line.trim(), show_snippets);

    // === CATEGORY 2: SECRETS & CREDENTIALS ===
    for m in RE_PRIVATE_KEY.find_iter(line) {
        suppressed_spans.push((m.start(), m.end()));
        line_flagged_secrets.insert(m.as_str().to_string());
        findings.push(AuditFinding {
            severity: Severity::Critical,
            category: FindingCategory::PrivateKey,
            file: rel_posix.to_string(),
            line: line_no,
            snippet: snippet.clone(),
            message: "PEM private key header detected".to_string(),
        });
    }

    for m in RE_AWS_KEY.find_iter(line) {
        let val = m.as_str();
        if !is_cosveil_l1_placeholder(val) {
            suppressed_spans.push((m.start(), m.end()));
            line_flagged_secrets.insert(val.to_string());
            findings.push(AuditFinding {
                severity: Severity::Critical,
                category: FindingCategory::AwsKey,
                file: rel_posix.to_string(),
                line: line_no,
                snippet: snippet.clone(),
                message: "AWS access key ID detected".to_string(),
            });
        }
    }

    for m in RE_JWT.find_iter(line) {
        let val = m.as_str();
        if !is_cosveil_l1_placeholder(val) {
            suppressed_spans.push((m.start(), m.end()));
            line_flagged_secrets.insert(val.to_string());
            findings.push(AuditFinding {
                severity: Severity::Critical,
                category: FindingCategory::JwtToken,
                file: rel_posix.to_string(),
                line: line_no,
                snippet: snippet.clone(),
                message: "JSON Web Token (JWT) detected".to_string(),
            });
        }
    }

    for caps in RE_JDBC_CRED.captures_iter(line) {
        if let (Some(full), Some(pass)) = (caps.get(0), caps.get(1)) {
            let pass_str = pass.as_str();
            if !is_safe_placeholder_value(pass_str) {
                suppressed_spans.push((pass.start(), pass.end()));
                line_flagged_secrets.insert(pass_str.to_string());
                line_flagged_secrets.insert(full.as_str().to_string());
                findings.push(AuditFinding {
                    severity: Severity::Critical,
                    category: FindingCategory::ConnectionSecret,
                    file: rel_posix.to_string(),
                    line: line_no,
                    snippet: snippet.clone(),
                    message: "JDBC connection string contains plaintext password".to_string(),
                });
            }
        }
    }

    for caps in RE_DSN_CRED.captures_iter(line) {
        if let (Some(full), Some(pass)) = (caps.get(0), caps.get(1)) {
            let pass_str = pass.as_str();
            if !is_safe_placeholder_value(pass_str) {
                suppressed_spans.push((pass.start(), pass.end()));
                line_flagged_secrets.insert(pass_str.to_string());
                line_flagged_secrets.insert(full.as_str().to_string());
                findings.push(AuditFinding {
                    severity: Severity::Critical,
                    category: FindingCategory::ConnectionSecret,
                    file: rel_posix.to_string(),
                    line: line_no,
                    snippet: snippet.clone(),
                    message: "Database/service DSN contains embedded plaintext password"
                        .to_string(),
                });
            }
        }
    }

    for m in RE_VENDOR_SECRET.find_iter(line) {
        let val = m.as_str();
        if !is_cosveil_l1_placeholder(val) && !line_flagged_secrets.contains(val) {
            suppressed_spans.push((m.start(), m.end()));
            line_flagged_secrets.insert(val.to_string());
            findings.push(AuditFinding {
                severity: Severity::High,
                category: FindingCategory::HighEntropySecret,
                file: rel_posix.to_string(),
                line: line_no,
                snippet: snippet.clone(),
                message: "API key or vendor secret token prefix detected".to_string(),
            });
        }
    }

    // S8: Structural JSON string & numeric credential fields (catching short/weak literals like `"password": "1234"` or `"admin"`).
    for caps in RE_JSON_CRED_STR.captures_iter(line) {
        if let (Some(key_m), Some(val_m)) = (caps.get(1), caps.get(2)) {
            let key_name = key_m.as_str();
            let val = val_m.as_str().trim();
            if !is_metadata_non_secret_key(key_name)
                && !is_safe_placeholder_value(val)
                && !line_flagged_secrets.contains(val)
                && !overlaps_any(val_m.start(), val_m.end(), suppressed_spans)
            {
                suppressed_spans.push((val_m.start(), val_m.end()));
                line_flagged_secrets.insert(val.to_string());
                findings.push(AuditFinding {
                    severity: Severity::High,
                    category: credential_category_for_key(key_name),
                    file: rel_posix.to_string(),
                    line: line_no,
                    snippet: snippet.clone(),
                    message: "Plaintext credential in a sensitive field".into(),
                });
            }
        }
    }

    for caps in RE_JSON_CRED_NUM.captures_iter(line) {
        if let (Some(key_m), Some(val_m)) = (caps.get(1), caps.get(2)) {
            let key_name = key_m.as_str();
            let val = val_m.as_str().trim();
            if !is_metadata_non_secret_key(key_name)
                && !line_flagged_secrets.contains(val)
                && !overlaps_any(val_m.start(), val_m.end(), suppressed_spans)
            {
                suppressed_spans.push((val_m.start(), val_m.end()));
                line_flagged_secrets.insert(val.to_string());
                findings.push(AuditFinding {
                    severity: Severity::High,
                    category: credential_category_for_key(key_name),
                    file: rel_posix.to_string(),
                    line: line_no,
                    snippet: snippet.clone(),
                    message: "Plaintext credential in a sensitive field".into(),
                });
            }
        }
    }

    // S8: Structural XML credential elements (e.g. `<password>1234</password>`, `<secret>changeme</secret>`).
    for caps in RE_XML_CRED.captures_iter(line) {
        if let (Some(key_m), Some(val_m)) = (caps.get(1), caps.get(2)) {
            let tag_name = key_m.as_str();
            let val = val_m.as_str().trim();
            if !is_metadata_non_secret_key(tag_name)
                && !is_safe_placeholder_value(val)
                && !is_null_or_bool_literal(val)
                && !line_flagged_secrets.contains(val)
                && !overlaps_any(val_m.start(), val_m.end(), suppressed_spans)
            {
                suppressed_spans.push((val_m.start(), val_m.end()));
                line_flagged_secrets.insert(val.to_string());
                findings.push(AuditFinding {
                    severity: Severity::High,
                    category: credential_category_for_key(tag_name),
                    file: rel_posix.to_string(),
                    line: line_no,
                    snippet: snippet.clone(),
                    message: "Plaintext credential in a sensitive field".into(),
                });
            }
        }
    }

    // S8: Generic key=value / key: value credential assignments (YAML, properties, .env, TOML, XML attrs, quoted code literals).
    for caps in RE_SECRET_ASSIGN.captures_iter(line) {
        let key_name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let val_match = caps.get(2).or_else(|| caps.get(3)).or_else(|| caps.get(4));
        if let Some(vm) = val_match {
            let val = vm.as_str().trim();
            let was_quoted = caps.get(2).is_some() || caps.get(3).is_some();
            if kind == LanguageKind::Yaml && crate::l1::yaml::is_indicator(line, crate::types::Span::new(vm.start(), vm.end())) {
                continue; // scalar syntax; its body is audited via data_fields
            }
            if !is_metadata_non_secret_key(key_name)
                && !line_flagged_secrets.contains(val)
                && !overlaps_any(vm.start(), vm.end(), suppressed_spans)
                && is_suspicious_assigned_secret(val, was_quoted, in_multiline_string, kind)
            {
                suppressed_spans.push((vm.start(), vm.end()));
                line_flagged_secrets.insert(val.to_string());
                findings.push(AuditFinding {
                    severity: Severity::High,
                    category: credential_category_for_key(key_name),
                    file: rel_posix.to_string(),
                    line: line_no,
                    snippet: snippet.clone(),
                    message: "Plaintext credential in a sensitive field".into(),
                });
            }
        }
    }

    // High-entropy string scan on quoted literals, multiline raw strings, and config values.
    scan_line_high_entropy(
        rel_posix,
        line_no,
        line,
        &snippet,
        kind,
        in_multiline_string,
        config,
        suppressed_spans,
        line_flagged_secrets,
        findings,
    );

    // === CATEGORY 3: PII & INTERNAL INFRASTRUCTURE ===
    for m in RE_EMAIL.find_iter(line) {
        let email = m.as_str();
        if is_safe_email(email) {
            continue;
        }
        if is_dsn_userinfo_match(line, m.start()) {
            continue;
        }
        suppressed_spans.push((m.start(), m.end()));
        findings.push(AuditFinding {
            severity: Severity::High,
            category: FindingCategory::EmailAddress,
            file: rel_posix.to_string(),
            line: line_no,
            snippet: snippet.clone(),
            message: "Email address detected".to_string(),
        });
    }

    for m in RE_PRIVATE_IP.find_iter(line) {
        let ip = m.as_str();
        if !is_cosveil_l1_placeholder(ip) {
            suppressed_spans.push((m.start(), m.end()));
            findings.push(AuditFinding {
                severity: Severity::High,
                category: FindingCategory::InternalIp,
                file: rel_posix.to_string(),
                line: line_no,
                snippet: snippet.clone(),
                message: "RFC 1918 private IP address detected".to_string(),
            });
        }
    }

    for m in RE_INTERNAL_DOMAIN.find_iter(line) {
        let domain = m.as_str();
        if is_safe_domain(domain) || namespaces.1.iter().any(|s| s.start <= namespaces.0 + m.start() && namespaces.0 + m.end() <= s.end) {
            continue;
        }
        let after = &line[m.end()..];
        if after.starts_with('(') {
            continue;
        }
        if after.starts_with('.')
            && after
                .as_bytes()
                .get(1)
                .map_or(false, |b| b.is_ascii_alphabetic())
        {
            continue;
        }
        suppressed_spans.push((m.start(), m.end()));
        findings.push(AuditFinding {
            severity: Severity::High,
            category: FindingCategory::InternalDomain,
            file: rel_posix.to_string(),
            line: line_no,
            snippet: snippet.clone(),
            message: "Internal corporate/local domain detected".to_string(),
        });
    }

    for m in RE_WIN_PATH.find_iter(line) {
        let path_str = m.as_str();
        if !is_cosveil_l1_placeholder(path_str) {
            suppressed_spans.push((m.start(), m.end()));
            findings.push(AuditFinding {
                severity: Severity::Medium,
                category: FindingCategory::LocalPath,
                file: rel_posix.to_string(),
                line: line_no,
                snippet: snippet.clone(),
                message: "Local Windows filesystem path detected".to_string(),
            });
        }
    }

    for caps in RE_UNIX_HOME_PATH.captures_iter(line) {
        if let Some(pm) = caps.get(1) {
            let path_str = pm.as_str();
            if !is_cosveil_l1_placeholder(path_str) {
                suppressed_spans.push((pm.start(), pm.end()));
                findings.push(AuditFinding {
                    severity: Severity::Medium,
                    category: FindingCategory::LocalPath,
                    file: rel_posix.to_string(),
                    line: line_no,
                    snippet: snippet.clone(),
                    message: "Local Unix home path detected".to_string(),
                });
            }
        }
    }

    // === CATEGORY 4: NON-ASCII / CJK TEXT ===
    if config.audit.check_non_ascii {
        if line.chars().any(|c| !c.is_ascii() && c != '\u{FEFF}') {
            findings.push(AuditFinding {
                severity: Severity::High,
                category: FindingCategory::NonAsciiText,
                file: rel_posix.to_string(),
                line: line_no,
                snippet,
                message: "Non-ASCII / CJK text detected in shadow file".to_string(),
            });
        }
    }
}

fn credential_category_for_key(key_name: &str) -> FindingCategory {
    let lower = key_name.to_ascii_lowercase();
    if lower.contains("pass") || lower.contains("pwd") {
        FindingCategory::ConnectionSecret
    } else {
        FindingCategory::HighEntropySecret
    }
}

/// Filter out non-secret metadata/policy/header-name keys like `enable_password_auth`,
/// `password_min_length`, `token_timeout`, `secret_ref`, etc.
fn is_metadata_non_secret_key(key_name: &str) -> bool {
    let lower = key_name.trim().to_ascii_lowercase().replace('-', "_");
    let leaf = lower.rsplit('.').next().unwrap_or(&lower);
    if leaf.starts_with("enable_")
        || leaf.starts_with("disable_")
        || leaf.starts_with("require_")
        || leaf.starts_with("use_")
        || leaf.starts_with("has_")
        || leaf.starts_with("is_")
        || leaf.starts_with("allow_")
        || leaf.starts_with("max_")
        || leaf.starts_with("min_")
    {
        return true;
    }
    for suffix in [
        "_enabled",
        "_disabled",
        "_required",
        "_length",
        "_len",
        "_timeout",
        "_ttl",
        "_expiry",
        "_expires",
        "_expiration",
        "_header",
        "_type",
        "_scheme",
        "_policy",
        "_encoder",
        "_hash",
        "_algo",
        "_algorithm",
        "_format",
        "_ref",
        "_env",
        "_arn",
        "_path",
        "_file",
        "_count",
        "_limit",
        "_size",
        "_prefix",
        "_suffix",
    ] {
        if leaf.ends_with(suffix) {
            return true;
        }
    }
    false
}

fn is_null_or_bool_literal(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "null" | "nil" | "~" | "true" | "false"
    )
}

fn safe_snippet(raw: &str, show_snippets: bool) -> String {
    if show_snippets {
        truncate_snippet(raw)
    } else {
        REDACTED_SNIPPET.to_string()
    }
}

fn split_lines_preserve_offsets(content: &str) -> Vec<&str> {
    if content.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = content.split('\n').collect();
    if content.ends_with('\n') {
        lines.pop();
    }
    lines
}

#[allow(clippy::too_many_arguments)]
fn scan_line_high_entropy(
    rel_posix: &str,
    line_no: usize,
    line: &str,
    snippet: &str,
    kind: LanguageKind,
    in_multiline_string: bool,
    config: &Config,
    suppressed_spans: &mut Vec<(usize, usize)>,
    line_flagged_secrets: &mut BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let mut candidates: Vec<(usize, usize, &str)> = Vec::new();

    // 1. Inspect all quoted string literals on the line.
    for caps in RE_QUOTED_STR.captures_iter(line) {
        let gm = caps.get(1).or_else(|| caps.get(2)).or_else(|| caps.get(3));
        if let Some(m) = gm {
            let s = m.as_str();
            if !s.is_empty() {
                if !s.chars().any(|c| c.is_whitespace()) {
                    candidates.push((m.start(), m.end(), s));
                } else {
                    let mut offset = 0usize;
                    for part in s.split_whitespace() {
                        if let Some(pos) = s[offset..].find(part) {
                            let abs_start = m.start() + offset + pos;
                            let abs_end = abs_start + part.len();
                            candidates.push((abs_start, abs_end, part));
                            offset += pos + part.len();
                        }
                    }
                }
            }
        }
    }

    // 2. For config/data files (YAML/properties/env/TOML/PlainText) and multi-line raw strings,
    //    also inspect unquoted value tokens. For XML, inspect only text strictly between `>` and `<`.
    if kind == LanguageKind::Xml {
        let mut rest = line;
        let mut base = 0usize;
        while let Some(gt) = rest.find('>') {
            let after_gt = &rest[gt + 1..];
            let text_end = after_gt.find('<').unwrap_or(after_gt.len());
            let inner = &after_gt[..text_end];
            let inner_abs = base + gt + 1;
            let mut offset = 0usize;
            for part in inner.split_whitespace() {
                if let Some(pos) = inner[offset..].find(part) {
                    let cleaned = part.trim_matches(|c: char| {
                        matches!(
                            c,
                            '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
                        )
                    });
                    if !cleaned.is_empty() {
                        let delta = part.find(cleaned).unwrap_or(0);
                        candidates.push((
                            inner_abs + offset + pos + delta,
                            inner_abs + offset + pos + delta + cleaned.len(),
                            cleaned,
                        ));
                    }
                    offset += pos + part.len();
                }
            }
            let advance = gt + 1 + text_end;
            base += advance;
            rest = &rest[advance..];
        }
    } else if kind.is_config_or_data() || kind == LanguageKind::PlainText || in_multiline_string {
        let mut offset = 0usize;
        for part in line.split_whitespace() {
            if let Some(pos) = line[offset..].find(part) {
                let abs_start = offset + pos;
                let (val_part, extra_off) = if let Some(eq_idx) = part.find('=') {
                    let rhs = &part[eq_idx + 1..];
                    if !rhs.is_empty() && !part.contains("://") {
                        (rhs, eq_idx + 1)
                    } else {
                        (part, 0)
                    }
                } else {
                    (part, 0)
                };
                let cleaned = val_part.trim_matches(|c: char| {
                    matches!(
                        c,
                        '"' | '\''
                            | '`'
                            | ','
                            | ';'
                            | '('
                            | ')'
                            | '['
                            | ']'
                            | '{'
                            | '}'
                            | '<'
                            | '>'
                    )
                });
                if !cleaned.is_empty() {
                    let delta = val_part.find(cleaned).unwrap_or(0);
                    candidates.push((
                        abs_start + extra_off + delta,
                        abs_start + extra_off + delta + cleaned.len(),
                        cleaned,
                    ));
                }
                offset += pos + part.len();
            }
        }
    }

    let min_len = config.audit.min_secret_len;
    let threshold = config.audit.entropy_threshold;

    for (start, end, cand) in candidates {
        if cand.len() < min_len {
            continue;
        }
        if line_flagged_secrets.contains(cand) || overlaps_any(start, end, suppressed_spans) {
            continue;
        }
        if is_excluded_from_entropy(cand) {
            continue;
        }
        if !has_secret_like_char_diversity(cand) {
            continue;
        }
        let entropy = shannon_entropy(cand);
        if entropy >= threshold {
            suppressed_spans.push((start, end));
            line_flagged_secrets.insert(cand.to_string());
            findings.push(AuditFinding {
                severity: Severity::High,
                category: FindingCategory::HighEntropySecret,
                file: rel_posix.to_string(),
                line: line_no,
                snippet: snippet.to_string(),
                message: format!(
                    "High-entropy secret string detected (len={}, entropy={:.2})",
                    cand.len(),
                    entropy
                ),
            });
        }
    }
}

fn overlaps_any(start: usize, end: usize, spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s, e)| start < e && end > s)
}

fn is_excluded_from_entropy(cand: &str) -> bool {
    if is_cosveil_l1_placeholder(cand) || is_cosveil_l3_symbol(cand) || cand.contains("COSVEIL_") {
        return true;
    }
    let lower = cand.to_ascii_lowercase();
    if cand.contains('<')
        || cand.contains('>')
        || cand.contains("=\"")
        || cand.contains("='")
        || cand.contains("://")
        || lower.starts_with("jdbc:")
        || lower.starts_with("file:")
        || lower.starts_with("classpath:")
        || lower.starts_with("urn:")
        || lower.starts_with("${")
        || lower.starts_with("{{")
    {
        return true;
    }
    if RE_ROUTE_PATH.is_match(cand)
        || RE_DOTTED_FQCN.is_match(cand)
        || RE_GO_MODULE_PATH.is_match(cand)
        || RE_WIN_PATH.is_match(cand)
    {
        return true;
    }
    if cand
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-' || b == b'.' || b == b':')
    {
        return true;
    }
    false
}

fn has_secret_like_char_diversity(cand: &str) -> bool {
    let has_upper = cand.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = cand.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = cand.bytes().any(|b| b.is_ascii_digit());
    let has_symbol = cand.bytes().any(|b| {
        matches!(
            b,
            b'+' | b'/' | b'=' | b'#' | b'@' | b'$' | b'%' | b'^' | b'&' | b'*' | b'!' | b'~'
        )
    });

    let classes = (has_upper as u8) + (has_lower as u8) + (has_digit as u8) + (has_symbol as u8);
    classes >= 3 || (classes >= 2 && (has_digit || has_symbol))
}

/// Only CoSVeil placeholders and explicit external env/template secret references are exempt
/// from credential findings. Weak literal passwords (`admin`, `1234`, `password`, `changeme`)
/// are NOT exempt (S8).
fn is_safe_placeholder_value(val: &str) -> bool {
    val.trim().is_empty() || is_cosveil_l1_placeholder(val) || crate::l1::is_env_placeholder(val)
}

fn is_suspicious_assigned_secret(
    val: &str,
    was_quoted: bool,
    in_multiline_string: bool,
    kind: LanguageKind,
) -> bool {
    if val.is_empty() || is_safe_placeholder_value(val) || is_null_or_bool_literal(val) {
        return false;
    }
    if val.contains('(')
        || val.contains(')')
        || val.contains('{')
        || val.contains('}')
        || val.contains("->")
        || val.contains("::")
        || val.starts_with('&')
        || val.starts_with('*')
    {
        return false;
    }

    // In Java/Go source code, unquoted RHS like `password = req.Password` is a variable reference,
    // not a credential literal (unless inside a multi-line raw string or text block).
    if kind.is_source_code() && !was_quoted && !in_multiline_string {
        return false;
    }

    // In structured config/data files or quoted string literals, ANY non-empty literal value
    // (including short/weak passwords like `admin`, `1234`, `password`, `secret`, `changeme`)
    // is a credential finding!
    true
}

fn is_safe_email(email: &str) -> bool {
    if is_cosveil_l1_placeholder(email) {
        return true;
    }
    let lower = email.to_ascii_lowercase();
    lower.ends_with("@example.invalid")
        || lower.ends_with("@example.com")
        || lower.ends_with("@example.org")
        || lower.ends_with("@example.net")
        || lower.ends_with("@example.test")
}

fn is_dsn_userinfo_match(line: &str, match_start: usize) -> bool {
    let prefix = &line[..match_start];
    if let Some(scheme_pos) = prefix.rfind("://") {
        let between = &prefix[scheme_pos + 3..];
        if !between.chars().any(|c| c.is_whitespace() || c == '/') && between.contains(':') {
            return true;
        }
    }
    false
}

fn is_safe_domain(domain: &str) -> bool {
    if is_cosveil_l1_placeholder(domain) {
        return true;
    }
    let lower = domain.to_ascii_lowercase();
    lower.ends_with(".example.test")
        || lower.ends_with(".example.invalid")
        || lower.ends_with(".example.com")
        || lower.ends_with(".example.org")
}

fn has_path_segment(norm_posix: &str, seg: &str) -> bool {
    norm_posix == seg
        || norm_posix.starts_with(&format!("{}/", seg))
        || norm_posix.contains(&format!("/{}/", seg))
        || norm_posix.ends_with(&format!("/{}", seg))
}

fn register_known_ident(set: &mut BTreeSet<String>, ident: &str) {
    let lower = ident.trim().to_ascii_lowercase();
    if !lower.is_empty() {
        set.insert(lower);
    }
    for seg in split_identifier_words(ident) {
        if !seg.is_empty() {
            set.insert(seg);
        }
    }
}

fn is_protected_gomod_line(trimmed: &str, config: &Config) -> bool {
    let rest = trimmed.strip_prefix("require ").unwrap_or(trimmed).trim();
    if let Some(first_tok) = rest.split_whitespace().next() {
        if first_tok.contains('/') && lang::go::is_protected_go_import(first_tok, config) {
            return true;
        }
    }
    false
}

fn is_protected_maven_coord(coord: &str, config: &Config) -> bool {
    const PROTECTED_MAVEN_PREFIXES: &[&str] = &[
        "org.springframework",
        "org.mybatis",
        "org.postgresql",
        "org.projectlombok",
        "org.apache",
        "com.fasterxml",
        "org.junit",
        "org.mockito",
        "org.slf4j",
        "ch.qos.logback",
        "io.micrometer",
        "io.swagger",
        "org.hibernate",
        "com.google",
        "com.zaxxer",
        "mysql",
        "com.mysql",
        "org.mariadb",
        "com.h2database",
        "spring-boot",
        "mybatis-spring",
        "postgresql",
        "lombok",
        "jackson-",
        "slf4j-",
        "logback-",
        "junit-",
        "mockito-",
        "hikaricp",
    ];
    let lower = coord.to_ascii_lowercase();
    if PROTECTED_MAVEN_PREFIXES
        .iter()
        .any(|pre| lower == *pre || lower.starts_with(pre))
    {
        return true;
    }
    lang::java::is_protected_java_import(&format!("{}.", lower), config)
}

fn mask_spans_with_spaces(line: &str, spans: &[(usize, usize)]) -> String {
    if spans.is_empty() {
        return line.to_string();
    }
    let mut bytes = line.as_bytes().to_vec();
    for &(s, e) in spans {
        let start = s.min(bytes.len());
        let end = e.min(bytes.len());
        for b in &mut bytes[start..end] {
            if b.is_ascii() {
                *b = b' ';
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| line.to_string())
}

fn is_candidate_unknown_vocab_segment(seg: &str) -> bool {
    let alpha_count = seg.bytes().filter(|b| b.is_ascii_alphabetic()).count();
    if alpha_count < 3 {
        return false;
    }
    if seg.len() >= 8 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    true
}

fn is_known_audit_word(
    seg: &str,
    config: &Config,
    vault_known_fakes: &BTreeSet<String>,
    file_known_words: &BTreeSet<String>,
) -> bool {
    if is_known_audit_word_direct(seg, config, vault_known_fakes, file_known_words) {
        return true;
    }

    let (sing, was_plural) = stemmer::singularize(seg);
    if was_plural
        && sing.len() >= 3
        && is_known_audit_word_direct(&sing, config, vault_known_fakes, file_known_words)
    {
        return true;
    }

    if let Some(base) = seg.strip_suffix("ies") {
        if base.len() >= 2 {
            let cand = format!("{}y", base);
            if is_known_audit_word_direct(&cand, config, vault_known_fakes, file_known_words) {
                return true;
            }
        }
    }
    for suffix in ["es", "s", "ed", "d", "ing", "er", "ly"] {
        if let Some(base) = seg.strip_suffix(suffix) {
            if base.len() >= 3
                && is_known_audit_word_direct(base, config, vault_known_fakes, file_known_words)
            {
                return true;
            }
            if (suffix == "ed" || suffix == "ing" || suffix == "er") && base.len() >= 2 {
                let with_e = format!("{}e", base);
                if is_known_audit_word_direct(&with_e, config, vault_known_fakes, file_known_words)
                {
                    return true;
                }
            }
        }
    }

    false
}

fn is_known_audit_word_direct(
    seg: &str,
    config: &Config,
    vault_known_fakes: &BTreeSet<String>,
    file_known_words: &BTreeSet<String>,
) -> bool {
    wordlists::is_protected_word(seg, &config.protected_words)
        || wordlists::is_synthetic_fake_stem(seg)
        || vault_known_fakes.contains(seg)
        || config.audit.allowed_unknown_words.contains(seg)
        || file_known_words.contains(seg)
        || AUDIT_KNOWN_TECH_AND_ENGLISH.contains(seg)
}

/// Compute a 0..=100 risk score from audit findings.
pub(crate) fn compute_risk_score(findings: &[AuditFinding]) -> u32 {
    let mut score: u32 = 0;
    for f in findings {
        let weight = match f.severity {
            Severity::Critical => 40,
            Severity::High => 20,
            Severity::Medium => 10,
            Severity::Low => 5,
        };
        score = score.saturating_add(weight);
    }
    score.min(100)
}

fn truncate_snippet(s: &str) -> String {
    const MAX_CHARS: usize = 100;
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= MAX_CHARS {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

/// Render an [`AuditReport`] as human-readable text or JSON.
///
/// Respects S4 nondisclosure: when `snippet` is redacted (`REDACTED_SNIPPET`), raw lines are
/// omitted from text output and kept redacted in JSON.
pub fn format_audit_report(report: &AuditReport, json: bool) -> String {
    if json {
        return serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string());
    }

    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    for f in &report.findings {
        match f.severity {
            Severity::Critical => crit += 1,
            Severity::High => high += 1,
            Severity::Medium => med += 1,
            Severity::Low => low += 1,
        }
    }

    let status = if report.passed {
        "PASS (CLEAN)"
    } else {
        "FAIL (BLOCKED)"
    };

    let mut out = String::new();
    out.push_str(&format!(
        "CoSVeil Privacy Audit — {}\n",
        report.target_dir.display()
    ));
    out.push_str(&format!(
        "Status: {} | Risk Score: {}/100 | Files Scanned: {} | Findings: {} (critical={}, high={}, medium={}, low={})\n",
        status,
        report.risk_score,
        report.files_scanned,
        report.findings.len(),
        crit,
        high,
        med,
        low
    ));

    out.push_str("Handoff: keep .git local for restore; exclude it and audit the exact copy before sharing.\n");

    if !report.findings.is_empty() {
        out.push('\n');
        for f in &report.findings {
            let loc = if f.line > 0 {
                format!("{}:{}", f.file, f.line)
            } else {
                f.file.clone()
            };
            out.push_str(&format!(
                "  [{:<8}] [{}] {} — {}\n",
                f.severity, f.category, loc, f.message
            ));
            if !f.snippet.is_empty() && f.snippet != REDACTED_SNIPPET {
                out.push_str(&format!("             > {}\n", f.snippet));
            }
        }
    }

    if !report.unknown_vocabulary.is_empty() {
        let words: Vec<&str> = report
            .unknown_vocabulary
            .iter()
            .map(|s| s.as_str())
            .collect();
        out.push_str(&format!(
            "\nUnknown Vocabulary ({}): {}\n",
            words.len(),
            words.join(", ")
        ));
    }

    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{encode_text_with_encoding, TextEncoding};
    use tempfile::TempDir;

    fn make_clean_shadow() -> TempDir {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join(".gitignore"),
            "target/\n*.class\n.cosveil/\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("src/main/java/com/velrik/torvek")).unwrap();
        fs::write(
            dir.path()
                .join("src/main/java/com/velrik/torvek/TorvekService.java"),
            r#"package com.velrik.torvek;

import java.math.BigDecimal;
import org.springframework.stereotype.Service;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

// [cosveil:comment]
@Service
public class TorvekService {
    private static final String API_KEY = "COSVEIL_SECRET_000123";
    private static final String ENDPOINT = "https://svc-000042.example.test/api/v1/torveks";
    private static final String CONTACT = "user000007@example.invalid";
    private static final String HOST = "198.51.100.12";
    private static final String LOCAL_DIR = "/workspace/masked_path_000009";

    public BigDecimal computeTorvekNet(BigDecimal gross, BigDecimal tax) {
        return gross.subtract(tax);
    }

    private void cvSym123456() {}
}
"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("internal/torvek")).unwrap();
        fs::write(
            dir.path().join("internal/torvek/handler.go"),
            r#"package torvek

import (
    "context"
    "encoding/json"
    "net/http"
    "gopkg.in/yaml.v3"
)

type TorvekRecord struct {
    TorvekID string `json:"torvek_id" db:"torvek_id"`
}

func HandleTorvekQuery(w http.ResponseWriter, r *http.Request) {
    _ = context.Background()
    _ = json.NewEncoder(w)
    _ = yaml.Unmarshal
}
"#,
        )
        .unwrap();
        dir
    }

    fn audit_dir(dir: &Path) -> AuditReport {
        run_audit(&AuditOptions {
            shadow_dir: dir.to_path_buf(),
            vault_path: None,
            config_path: None,
            json_output: false,
        })
        .unwrap()
    }

    #[test]
    fn clean_shadow_passes_with_zero_findings_and_exit_0() {
        let dir = make_clean_shadow();
        let report = audit_dir(dir.path());
        assert!(
            report.passed,
            "expected clean shadow to pass, got findings: {:?}",
            report.findings
        );
        assert_eq!(report.risk_score, 0);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn audits_gitignored_backup_dir_for_vault_and_secrets_s2() {
        let dir = make_clean_shadow();
        fs::write(dir.path().join(".gitignore"), "backup/\n.cosveil/\n").unwrap();
        fs::create_dir_all(dir.path().join("backup")).unwrap();
        fs::write(dir.path().join("backup/vault.json"), "{}").unwrap();

        let report = audit_dir(dir.path());
        assert_eq!(report.exit_code(), 2);
        assert!(report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::VaultLeak && f.file == "backup/vault.json"));
    }

    #[test]
    fn blocks_opaque_binary_by_default_and_allows_explicit_ext_s3() {
        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("logo.png"),
            &[0x89, 0x50, 0x4E, 0x47, 0x00, 0x0A],
        )
        .unwrap();

        let blocked = audit_dir(dir.path());
        assert_eq!(blocked.exit_code(), 2);
        assert!(blocked
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::OpaqueBinary && f.file == "logo.png"));
        // Opaque PNG must NOT be counted as text-scanned.
        let clean_count = audit_dir(make_clean_shadow().path()).files_scanned;
        assert_eq!(blocked.files_scanned, clean_count);

        let mut extra = AuditExtraOptions::default();
        extra.allow_opaque_exts.insert("png".to_string());
        let approved = run_audit_with_options(
            &AuditOptions {
                shadow_dir: dir.path().to_path_buf(),
                vault_path: None,
                config_path: None,
                json_output: false,
            },
            &extra,
        )
        .unwrap();
        assert!(
            approved.passed,
            "expected approved png to pass: {:?}",
            approved.findings
        );
    }

    #[test]
    fn decodes_and_audits_utf16_config_secrets_s3() {
        let dir = make_clean_shadow();
        let utf16_cfg = encode_text_with_encoding(
            "password=CanaryUtf16Secret99!\r\n",
            TextEncoding::Utf16LeBom,
        );
        fs::write(dir.path().join("secret.properties"), &utf16_cfg).unwrap();

        let report = audit_dir(dir.path());
        assert_eq!(report.exit_code(), 2);
        assert!(report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::ConnectionSecret));
    }

    #[test]
    fn nondisclosure_omits_secret_canary_from_text_and_json_by_default_s4() {
        let dir = make_clean_shadow();
        let canary = "CanaryZorblaxSecretToken987654";
        fs::write(
            dir.path().join("leak.yml"),
            format!("api_key: {}\n", canary),
        )
        .unwrap();

        let report = audit_dir(dir.path());
        assert_eq!(report.exit_code(), 2);
        let text = format_audit_report(&report, false);
        let json = format_audit_report(&report, true);
        assert!(
            !text.contains(canary) && !text.contains("zorblax"),
            "canary leaked in default text report:\n{}",
            text
        );
        assert!(
            !json.contains(canary) && !json.contains("zorblax"),
            "canary leaked in default JSON report:\n{}",
            json
        );
        assert!(report
            .findings
            .iter()
            .all(|f| f.snippet == REDACTED_SNIPPET));

        // Opt-in `--show-snippets` reveals snippet for local inspection.
        let mut extra = AuditExtraOptions::default();
        extra.show_snippets = true;
        let shown = run_audit_with_options(
            &AuditOptions {
                shadow_dir: dir.path().to_path_buf(),
                vault_path: None,
                config_path: None,
                json_output: false,
            },
            &extra,
        )
        .unwrap();
        assert!(shown.findings.iter().any(|f| f.snippet.contains(canary)));
    }

    #[test]
    fn detects_structured_json_and_xml_weak_passwords_s8() {
        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("db.json"),
            "{\n  \"password\": \"1234\",\n  \"adminSecret\": \"admin\",\n  \"safeRef\": \"${DB_PASS}\",\n  \"masked\": \"COSVEIL_PASS_000001\",\n  \"password_min_length\": 8\n}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("db.xml"),
            "<config><password>changeme</password><token>abc</token><secret>${APP_SECRET}</secret></config>\n",
        )
        .unwrap();

        let report = audit_dir(dir.path());
        assert_eq!(report.exit_code(), 2);
        let json_pass = report
            .findings
            .iter()
            .any(|f| f.file == "db.json" && f.category == FindingCategory::ConnectionSecret);
        let xml_pass = report
            .findings
            .iter()
            .any(|f| f.file == "db.xml" && f.category == FindingCategory::ConnectionSecret);
        let xml_tok = report
            .findings
            .iter()
            .any(|f| f.file == "db.xml" && f.category == FindingCategory::HighEntropySecret);
        assert!(
            json_pass,
            "missed JSON weak password: {:?}",
            report.findings
        );
        assert!(xml_pass, "missed XML weak password: {:?}", report.findings);
        assert!(xml_tok, "missed XML weak token: {:?}", report.findings);
        // Safe env ref & metadata length must NOT be flagged.
        assert!(!report
            .findings
            .iter()
            .any(|f| f.message.contains("password_min_length") || f.message.contains("safeRef")));
    }

    #[test]
    fn audits_shadow_git_history_for_deleted_secret_nonbaseline_author_and_nested_git_s7() {
        let dir = make_clean_shadow();
        let iso = IsolatedGitEnv::new().unwrap();
        let run = |args: &[&str], author_name: &str, author_email: &str| {
            let out = iso
                .command(dir.path())
                .args(args)
                .env("GIT_AUTHOR_NAME", author_name)
                .env("GIT_AUTHOR_EMAIL", author_email)
                .env("GIT_COMMITTER_NAME", author_name)
                .env("GIT_COMMITTER_EMAIL", author_email)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let tmpl = iso.template_arg();
        run(
            &["init", &tmpl],
            "CoSVeil Baseline",
            "baseline@example.invalid",
        );
        run(
            &["add", "-A"],
            "CoSVeil Baseline",
            "baseline@example.invalid",
        );
        run(
            &["commit", "--no-verify", "-m", "cosveil baseline"],
            "CoSVeil Baseline",
            "baseline@example.invalid",
        );

        // Clean baseline git history must pass with exit 0!
        let clean = audit_dir(dir.path());
        assert!(
            clean.passed,
            "clean git history failed: {:?}",
            clean.findings
        );

        // Commit a secret with a real developer identity, then remove the secret in a second commit!
        fs::write(dir.path().join("temp_leak.txt"), "AKIAIOSFODNN7EXAMPLE\n").unwrap();
        run(&["add", "-A"], "Jane RealDev", "jane@secret-corp.com");
        run(
            &["commit", "--no-verify", "-m", "accidental secret"],
            "Jane RealDev",
            "jane@secret-corp.com",
        );
        fs::remove_file(dir.path().join("temp_leak.txt")).unwrap();
        run(
            &["add", "-A"],
            "CoSVeil Baseline",
            "baseline@example.invalid",
        );
        run(
            &["commit", "--no-verify", "-m", "remove secret"],
            "CoSVeil Baseline",
            "baseline@example.invalid",
        );

        let after = audit_dir(dir.path());
        assert_eq!(after.exit_code(), 2);
        assert!(after
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::GitHistoryLeak
                && f.message.contains("non-baseline author")));
        assert!(after.findings.iter().any(
            |f| f.category == FindingCategory::GitHistoryLeak && f.message.contains("aws_key")
        ));
        // Nondisclosure: neither real email nor AWS key appears in default output!
        let json = format_audit_report(&after, true);
        assert!(!json.contains("jane@secret-corp.com"));
        assert!(!json.contains("AKIAIOSFODNN7EXAMPLE"));

        // Nested `.git` directory below root must be flagged as Critical GitHistoryLeak.
        let dir2 = make_clean_shadow();
        fs::create_dir_all(dir2.path().join("sub/.git")).unwrap();
        let nested = audit_dir(dir2.path());
        assert_eq!(nested.exit_code(), 2);
        assert!(nested.findings.iter().any(|f| {
            f.category == FindingCategory::GitHistoryLeak
                && f.severity == Severity::Critical
                && f.file == "sub/.git"
        }));
    }

    #[test]
    fn detects_all_secret_categories() {
        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.txt"),
            "token = \"k9X#mP2vQ8nL4wR7tY1zB5cF0jH3dG6sA9uE2iO8\"\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert_eq!(r.exit_code(), 2);
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::HighEntropySecret));

        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.txt"),
            "aws = \"AKIAIOSFODNN7EXAMPLE\"\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::AwsKey));

        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.txt"),
            "auth = \"Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\"\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::JwtToken));

        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.txt"),
            "-----BEGIN RSA PRIVATE KEY-----\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::PrivateKey));

        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.yml"),
            "url: jdbc:postgresql://10.0.1.5:5432/prod?user=admin&password=Secret123!\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::ConnectionSecret));
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::InternalIp));
    }

    #[test]
    fn detects_pii_infra_cjk_and_unknown_vocabulary() {
        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.txt"),
            "owner: alice.chen@secret-bank.com\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::EmailAddress));

        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.yml"),
            "hosts:\n  - 10.24.8.15\n  - 172.16.42.9\n  - 192.168.100.55\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        let ip_count = r
            .findings
            .iter()
            .filter(|f| f.category == FindingCategory::InternalIp)
            .count();
        assert_eq!(ip_count, 3);

        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.yml"),
            "jira: https://jira.acme-corp.internal/browse/1\npath: C:\\Users\\jdoe\\work\\secret\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::InternalDomain));
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::LocalPath));

        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.java"),
            "// 内部发薪逻辑，禁止外泄\nString s = \"内部异常\";\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::NonAsciiText));

        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("leak.java"),
            "public class AcmePay { String zhenXinLedger; }\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert_eq!(r.exit_code(), 2);
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::UnknownVocabulary));
        assert!(r.unknown_vocabulary.contains("acme"));
        assert!(r.unknown_vocabulary.contains("zhen"));
        assert!(r.unknown_vocabulary.contains("xin"));
    }

    #[test]
    fn risk_score_and_report_formatting_work_for_text_and_json() {
        let findings = vec![
            AuditFinding {
                severity: Severity::Critical,
                category: FindingCategory::AwsKey,
                file: "a.java".to_string(),
                line: 3,
                snippet: REDACTED_SNIPPET.to_string(),
                message: "aws key".to_string(),
            },
            AuditFinding {
                severity: Severity::Medium,
                category: FindingCategory::UnknownVocabulary,
                file: "b.java".to_string(),
                line: 9,
                snippet: REDACTED_SNIPPET.to_string(),
                message: "unknown".to_string(),
            },
        ];
        assert_eq!(compute_risk_score(&findings), 50);

        let report = AuditReport {
            target_dir: PathBuf::from("shadow"),
            files_scanned: 5,
            findings,
            unknown_vocabulary: ["acme".to_string()].into_iter().collect(),
            risk_score: 50,
            passed: false,
        };
        let text = format_audit_report(&report, false);
        assert!(text.contains("FAIL (BLOCKED)"));
        assert!(text.contains("50/100"));
        assert!(text.contains("acme"));
        assert!(!text.contains("> "));

        let json_out = format_audit_report(&report, true);
        let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["risk_score"], 50);
        assert_eq!(parsed["passed"], false);
    }

    #[test]
    fn audit_with_vault_whitelists_custom_pinned_fake_stems() {
        let dir = make_clean_shadow();
        // Explicit vault paths must have inspectable ancestors, which the OS
        // temp directory does not guarantee on a restricted Windows account.
        let vault_dir = TempDir::new_in(std::env::current_exe().unwrap().parent().unwrap()).unwrap();
        let mut vault = Vault::new_deterministic("test-audit-vault");
        vault
            .register_pinned_stem("payroll", "xenoflux", None, &BTreeSet::new())
            .unwrap();
        let v_path = vault.save(vault_dir.path()).unwrap();

        fs::write(
            dir.path().join("src/XenofluxHelper.java"),
            "public class XenofluxHelper { int xenofluxsCount; }\n",
        )
        .unwrap();

        let without_vault = audit_dir(dir.path());
        assert!(!without_vault.passed);
        assert!(without_vault.unknown_vocabulary.contains("xenoflux"));

        let with_vault = run_audit(&AuditOptions {
            shadow_dir: dir.path().to_path_buf(),
            vault_path: Some(v_path),
            config_path: None,
            json_output: false,
        })
        .unwrap();
        assert!(
            with_vault.passed,
            "expected vault-whitelisted custom fake stem to pass, got: {:?}",
            with_vault.findings
        );
    }

    #[test]
    fn detects_high_entropy_secret_in_multiline_raw_strings_and_cjk_filenames() {
        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("internal/torvek/raw.go"),
            "package torvek\n\nconst raw = `\nheader: k9X#mP2vQ8nL4wR7tY1zB5cF0jH3dG6sA9uE2iO8\n`\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert_eq!(r.exit_code(), 2);
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::HighEntropySecret));

        let dir = make_clean_shadow();
        fs::write(
            dir.path().join("src/main/java/com/velrik/torvek/Block.java"),
            "package com.velrik.torvek;\npublic class Block {\n    String s = \"\"\"\n        k9X#mP2vQ8nL4wR7tY1zB5cF0jH3dG6sA9uE2iO8\n        \"\"\";\n}\n",
        )
        .unwrap();
        let r = audit_dir(dir.path());
        assert_eq!(r.exit_code(), 2);
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::HighEntropySecret));

        let dir = make_clean_shadow();
        fs::create_dir_all(dir.path().join("docs")).unwrap();
        fs::write(dir.path().join("docs/薪酬说明.md"), "service status ok\n").unwrap();
        let r = audit_dir(dir.path());
        assert_eq!(r.exit_code(), 2);
        assert!(r
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::NonAsciiText && f.file.contains("薪酬说明")));
    }
}
