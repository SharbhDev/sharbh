//! Deterministic ASD-STE100 Issue 9 rules (`STE-001..STE-008`) and phrase matcher.

use crate::{LintSeverity, LoadedExternalDict, SteDiagnostic, SteGlossary, mask_markdown_document};
use serde::Serialize;
use srx_proto::ByteOffset;
use std::collections::{BTreeMap, BTreeSet};

/// Static metadata for one built-in `srx-lint` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct SteRuleSpec {
    pub rule_id: &'static str,
    pub name: &'static str,
    pub default_severity: LintSeverity,
    pub short_description: &'static str,
    pub help: &'static str,
}

/// Canonical catalog of built-in rules `STE-001` through `STE-008`.
pub const STE_RULE_CATALOG: &[SteRuleSpec] = &[
    SteRuleSpec {
        rule_id: "STE-001",
        name: "Contraction",
        default_severity: LintSeverity::Error,
        short_description: "ASD-STE100 forbids contractions.",
        help: "Write the full uncontracted form.",
    },
    SteRuleSpec {
        rule_id: "STE-002",
        name: "BannedVocabulary",
        default_severity: LintSeverity::Error,
        short_description: "Banned or filler term violates controlled vocabulary.",
        help: "Replace with the approved term from the glossary.",
    },
    SteRuleSpec {
        rule_id: "STE-003",
        name: "ProgressiveIngVerb",
        default_severity: LintSeverity::Warning,
        short_description: "Possible progressive -ing verb outside Technical Names.",
        help: "Use simple tense or declare a Technical Name.",
    },
    SteRuleSpec {
        rule_id: "STE-004",
        name: "DescriptiveSentenceLength",
        default_severity: LintSeverity::Warning,
        short_description: "Descriptive sentence exceeds 25 words.",
        help: "Split into shorter active-voice sentences.",
    },
    SteRuleSpec {
        rule_id: "STE-005",
        name: "ProceduralSentenceLength",
        default_severity: LintSeverity::Warning,
        short_description: "Procedural sentence exceeds 20 words.",
        help: "Split into shorter imperative instructions.",
    },
    SteRuleSpec {
        rule_id: "STE-006",
        name: "NounClusterLength",
        default_severity: LintSeverity::Warning,
        short_description: "Noun cluster exceeds 3 words outside Technical Names.",
        help: "Break the cluster with prepositions or declare a Technical Name.",
    },
    SteRuleSpec {
        rule_id: "STE-007",
        name: "PassiveVoice",
        default_severity: LintSeverity::Warning,
        short_description: "Possible passive voice construction.",
        help: "Rewrite the sentence in active voice.",
    },
    SteRuleSpec {
        rule_id: "STE-008",
        name: "ForbiddenStyle",
        default_severity: LintSeverity::Warning,
        short_description: "Promotional word, decorative adverb, or idiom.",
        help: "Use objective, literal technical prose.",
    },
];

/// Looks up one static rule specification by `rule_id`.
pub fn lookup_rule_spec(rule_id: &str) -> Option<&'static SteRuleSpec> {
    STE_RULE_CATALOG.iter().find(|s| s.rule_id == rule_id)
}

const MAX_PHRASE_TOKENS: usize = 8;

const CONTRACTIONS: &[&str] = &[
    "don't",
    "can't",
    "won't",
    "isn't",
    "aren't",
    "wasn't",
    "weren't",
    "doesn't",
    "didn't",
    "haven't",
    "hasn't",
    "hadn't",
    "wouldn't",
    "couldn't",
    "shouldn't",
    "it's",
    "we're",
    "they're",
    "you're",
    "i'm",
    "that's",
    "there's",
    "here's",
    "what's",
    "let's",
    "we've",
    "they've",
    "you've",
    "i've",
    "we'll",
    "they'll",
    "you'll",
    "i'll",
    "who's",
    "that'll",
    "should've",
    "could've",
    "would've",
];

const BUILTIN_FILLER_VERBS: &[(&str, &str)] = &[
    ("utilize", "use"),
    ("utilizes", "uses"),
    ("utilized", "used"),
    ("leverage", "use"),
    ("leverages", "uses"),
    ("leveraged", "used"),
    ("ensure", "verify"),
    ("ensures", "verifies"),
    ("ensured", "verified"),
    ("facilitate", "help"),
    ("facilitates", "helps"),
    ("facilitated", "helped"),
    ("synergize", "combine"),
    ("synergizes", "combines"),
    ("synergized", "combined"),
];

const ING_ALLOWLIST: &[&str] = &[
    "thing",
    "string",
    "ring",
    "king",
    "wing",
    "sing",
    "bring",
    "spring",
    "morning",
    "evening",
    "setting",
    "warning",
    "heading",
    "padding",
    "binding",
    "routing",
    "logging",
    "testing",
    "tooling",
    "hosting",
    "pairing",
    "staging",
    "versioning",
    "encoding",
    "decoding",
    "signing",
    "billing",
    "missing",
    "existing",
    "remaining",
    "following",
    "pending",
    "running",
    "nothing",
    "something",
    "anything",
    "everything",
    "during",
    "using",
    "being",
    "having",
    "going",
    "ceiling",
    "sibling",
    "opening",
    "closing",
    "mapping",
    "listing",
    "scaffolding",
    "monitoring",
    "tracking",
    "building",
    "checking",
    "parsing",
    "pinning",
    "masking",
    "framing",
    "streaming",
    "starting",
    "stopping",
    "reading",
    "writing",
    "waiting",
    "sending",
    "working",
    "blocking",
    "feeling",
    "meeting",
    "meaning",
    "finding",
];

const FORBIDDEN_STYLE_PHRASES: &[&str] = &[
    // Promotional adjectives.
    "revolutionary",
    "cutting-edge",
    "world-class",
    "best-in-class",
    "state-of-the-art",
    "enterprise-grade",
    "production-grade",
    "battle-tested",
    "next-generation",
    "next-gen",
    "game-changing",
    "supercharged",
    "ultra-fast",
    "lightning-fast",
    "rock-solid",
    "bulletproof",
    "magical",
    "awesome",
    "amazing",
    "fantastic",
    "seamless",
    "effortless",
    // Decorative adverbs.
    "simply",
    "easily",
    "obviously",
    "seamlessly",
    "effortlessly",
    "blazingly",
    "basically",
    "actually",
    "literally",
    "incredibly",
    "amazingly",
    "dramatically",
    "massively",
    "totally",
    // Idioms and slang.
    "out of the box",
    "under the hood",
    "silver bullet",
    "low-hanging fruit",
    "move the needle",
    "deep dive",
    "boil the ocean",
    "at the end of the day",
    "in a nutshell",
    "piece of cake",
    "no-brainer",
    "gotcha",
    "automagically",
    "bikeshed",
    "bikeshedding",
];

const BE_AUXILIARIES: &[&str] = &["is", "am", "are", "was", "were", "be", "been", "being"];

const PASSIVE_ADVERBS: &[&str] = &[
    "not",
    "never",
    "always",
    "already",
    "also",
    "still",
    "only",
    "safely",
    "strictly",
    "cleanly",
    "first",
    "then",
    "often",
    "typically",
    "usually",
    "automatically",
    "silently",
    "explicitly",
    "locally",
    "remotely",
];

const PASSIVE_PARTICIPLES: &[&str] = &[
    // Irregular past participles.
    "written", "read", "built", "sent", "kept", "held", "lost", "made", "paid", "sold", "told",
    "worn", "torn", "born", "done", "gone", "seen", "shown", "known", "grown", "drawn", "thrown",
    "given", "taken", "broken", "chosen", "driven", "frozen", "hidden", "proven", "spoken",
    "stolen", "caught", "taught", "bought", "fought", "brought", "thought", "found", "bound",
    "dropped", "stopped", "skipped", "parsed",
    // Action -ed participles (excludes common predicate adjectives).
    "deleted", "removed", "rejected", "created", "updated", "modified", "executed", "invoked",
    "called", "copied", "moved", "renamed", "emitted", "recorded", "stored", "loaded", "saved",
    "applied", "checked", "tested", "scanned", "flushed", "cleared", "merged", "pushed", "pulled",
    "fetched", "cloned", "spawned", "killed", "blocked", "denied", "logged", "hashed", "decoded",
    "encoded", "redacted", "masked", "replayed", "replaced", "resolved", "restored", "revoked",
    "rotated", "shipped", "scrubbed", "trimmed", "wrapped",
];

/// Closed-class boundary words that break candidate noun clusters (`STE-006`).
const NON_NOUN_WORDS: &[&str] = &[
    // Determiners / articles / quantifiers.
    "a",
    "an",
    "the",
    "this",
    "that",
    "these",
    "those",
    "each",
    "every",
    "some",
    "any",
    "all",
    "no",
    "none",
    "both",
    "many",
    "much",
    "more",
    "most",
    "few",
    "less",
    "least",
    "other",
    "another",
    "such",
    "own",
    "same",
    "first",
    "second",
    "third",
    "last",
    "next",
    "new",
    "old",
    // Pronouns.
    "i",
    "me",
    "my",
    "mine",
    "we",
    "us",
    "our",
    "ours",
    "you",
    "your",
    "yours",
    "he",
    "him",
    "his",
    "she",
    "her",
    "hers",
    "it",
    "its",
    "they",
    "them",
    "their",
    "theirs",
    "who",
    "whom",
    "whose",
    "which",
    "what",
    "when",
    "where",
    "why",
    "how",
    // Prepositions.
    "in",
    "on",
    "at",
    "by",
    "for",
    "from",
    "to",
    "of",
    "with",
    "without",
    "into",
    "onto",
    "upon",
    "over",
    "under",
    "above",
    "below",
    "between",
    "among",
    "through",
    "across",
    "around",
    "near",
    "before",
    "after",
    "during",
    "until",
    "since",
    "within",
    "against",
    "about",
    "as",
    "per",
    "via",
    "off",
    "out",
    "up",
    "down",
    // Conjunctions.
    "and",
    "or",
    "but",
    "nor",
    "so",
    "yet",
    "if",
    "else",
    "unless",
    "while",
    "because",
    "although",
    "though",
    "whether",
    "than",
    "then",
    // Auxiliaries & modals.
    "is",
    "am",
    "are",
    "was",
    "were",
    "be",
    "been",
    "being",
    "have",
    "has",
    "had",
    "do",
    "does",
    "did",
    "will",
    "would",
    "shall",
    "should",
    "can",
    "could",
    "may",
    "might",
    "must",
    // Common verbs, adverbs, and adjectives.
    "not",
    "never",
    "always",
    "only",
    "also",
    "very",
    "too",
    "just",
    "now",
    "here",
    "there",
    "still",
    "even",
    "fast",
    "slow",
    "short",
    "long",
    "high",
    "low",
    "big",
    "small",
    "true",
    "false",
    "good",
    "bad",
    "clean",
    "dirty",
    "safe",
    "valid",
    "invalid",
    "empty",
    "full",
    "open",
    "closed",
    "run",
    "runs",
    "stop",
    "stops",
    "start",
    "starts",
    "use",
    "uses",
    "used",
    "make",
    "makes",
    "made",
    "keep",
    "keeps",
    "kept",
    "send",
    "sends",
    "sent",
    "read",
    "reads",
    "write",
    "writes",
    "wrote",
    "load",
    "loads",
    "save",
    "saves",
    "pass",
    "passes",
    "fail",
    "fails",
    "check",
    "checks",
    "skip",
    "skips",
    "drop",
    "drops",
    "edit",
    "edits",
    "add",
    "adds",
    "set",
    "sets",
    "get",
    "gets",
    "put",
    "puts",
    "build",
    "builds",
    "built",
    "test",
    "tests",
    "verify",
    "verifies",
    "allow",
    "allows",
    "deny",
    "denies",
    "block",
    "blocks",
    "reject",
    "rejects",
    "accept",
    "accepts",
    "return",
    "returns",
    "emit",
    "emits",
    "parse",
    "parses",
    "match",
    "matches",
    "store",
    "stores",
    "move",
    "moves",
    "copy",
    "copies",
    "sort",
    "sorts",
    "split",
    "splits",
    "join",
    "joins",
    "stay",
    "stays",
    "hold",
    "holds",
    "find",
    "finds",
    "show",
    "shows",
    "opens",
    "close",
    "closes",
    "update",
    "updates",
    "remove",
    "removes",
    "delete",
    "deletes",
    "create",
    "creates",
    "finish",
    "finishes",
    "reach",
    "reaches",
    "grow",
    "grows",
    "careful",
    "carefully",
    "strict",
    "extra",
    "well",
    "beyond",
    "local",
    "remote",
    "active",
    "plain",
    "clear",
    "total",
    "exact",
    "single",
    "double",
    "static",
    "public",
    "private",
    "default",
    "custom",
    "raw",
    "final",
];

#[derive(Debug, Default)]
struct PhraseTrie {
    children: BTreeMap<String, PhraseTrie>,
    terminal: Option<String>,
}

impl PhraseTrie {
    fn insert(&mut self, phrase: &str, canonical_label: String) {
        let parts: Vec<String> = phrase
            .split_whitespace()
            .filter_map(normalize_token_key)
            .collect();
        if parts.is_empty() || parts.len() > MAX_PHRASE_TOKENS {
            return;
        }
        let mut node = self;
        for part in parts {
            node = node.children.entry(part).or_default();
        }
        node.terminal = Some(canonical_label);
    }

    fn longest_match(&self, masked: &str, tokens: &[Token], start: usize) -> Option<(usize, &str)> {
        let mut node = self;
        let mut best: Option<(usize, &str)> = None;
        let max_end = (start + MAX_PHRASE_TOKENS).min(tokens.len());
        for (offset, tok) in tokens[start..max_end].iter().enumerate() {
            if offset > 0
                && !gap_is_whitespace_only(masked, tokens[start + offset - 1].end, tok.start)
            {
                break;
            }
            let Some(next) = node.children.get(&tok.key) else {
                break;
            };
            node = next;
            if let Some(ref label) = node.terminal {
                best = Some((offset + 1, label.as_str()));
            }
        }
        best
    }
}

#[derive(Debug, Clone)]
struct Token {
    start: usize,
    end: usize,
    key: String,
    is_alpha_word: bool,
}

#[derive(Debug, Clone)]
struct ProseBlock {
    start: usize,
    end: usize,
    is_procedural: bool,
}

/// Runs all deterministic `STE-001..STE-008` checks over `prose` with exact UTF-8 byte offsets.
pub(crate) fn check_document_rules(
    rel_path: &str,
    prose: &str,
    glossary: &SteGlossary,
    ext_dict: Option<&LoadedExternalDict>,
) -> Vec<SteDiagnostic> {
    let masked = mask_markdown_document(prose);
    let mut diagnostics = Vec::new();

    // Build phrase tries and lookup maps once per document.
    let mut tn_trie = PhraseTrie::default();
    let mut tn_single = BTreeSet::new();
    for tn in &glossary.technical_names {
        let norm_words: Vec<String> = tn
            .split_whitespace()
            .filter_map(normalize_token_key)
            .collect();
        if norm_words.len() == 1 {
            tn_single.insert(norm_words[0].clone());
        } else if !norm_words.is_empty() {
            tn_trie.insert(tn, tn.clone());
        }
    }

    let mut ext_approved_trie = PhraseTrie::default();
    let mut ext_approved_single = BTreeSet::new();
    if let Some(ext) = ext_dict {
        for term in &ext.approved_terms {
            insert_phrase_or_single(term, &mut ext_approved_trie, &mut ext_approved_single);
        }
    }

    let tv_forms = build_technical_verb_forms(&glossary.technical_verbs);
    let tv_past_forms = build_technical_verb_past_forms(&glossary.technical_verbs);

    // Preferred replacement precedence: external dict > glossary > built-in filler verbs.
    let mut replacements: BTreeMap<String, String> = BTreeMap::new();
    for &(forb, repl) in BUILTIN_FILLER_VERBS {
        replacements.insert(forb.to_owned(), repl.to_owned());
    }
    for r in &glossary.preferred_replacements {
        if let Some(k) = normalize_phrase_key(&r.forbidden) {
            replacements.insert(k, r.replacement.clone());
        }
    }
    if let Some(ext) = ext_dict {
        for r in &ext.preferred_replacements {
            if let Some(k) = normalize_phrase_key(&r.forbidden) {
                replacements.insert(k, r.replacement.clone());
            }
        }
    }

    let mut glossary_banned_trie = PhraseTrie::default();
    let mut glossary_banned_single = BTreeSet::new();
    for term in glossary
        .banned_terms
        .iter()
        .chain(glossary.preferred_replacements.iter().map(|r| &r.forbidden))
    {
        insert_phrase_or_single(term, &mut glossary_banned_trie, &mut glossary_banned_single);
    }

    let mut secondary_banned_trie = PhraseTrie::default();
    let mut secondary_banned_single = BTreeSet::new();
    for &(forb, _) in BUILTIN_FILLER_VERBS {
        secondary_banned_single.insert(forb.to_owned());
    }
    if let Some(ext) = ext_dict {
        for term in ext
            .banned_terms
            .iter()
            .chain(ext.preferred_replacements.iter().map(|r| &r.forbidden))
        {
            insert_phrase_or_single(
                term,
                &mut secondary_banned_trie,
                &mut secondary_banned_single,
            );
        }
    }

    let mut style_trie = PhraseTrie::default();
    let mut style_single = BTreeSet::new();
    for &phrase in FORBIDDEN_STYLE_PHRASES {
        insert_phrase_or_single(phrase, &mut style_trie, &mut style_single);
    }

    let blocks = segment_prose_blocks(&masked);
    for block in blocks {
        let tokens = tokenize_block(&masked, block.start, block.end);
        if tokens.is_empty() {
            continue;
        }

        // Tag tokens covered by multi-word or single-word Technical Names.
        let mut is_tn = vec![false; tokens.len()];
        let mut ti = 0usize;
        while ti < tokens.len() {
            if let Some((span_len, _)) = tn_trie.longest_match(&masked, &tokens, ti) {
                for flag in &mut is_tn[ti..ti + span_len] {
                    *flag = true;
                }
                ti += span_len;
                continue;
            }
            if tn_single.contains(&tokens[ti].key) {
                is_tn[ti] = true;
            }
            ti += 1;
        }

        // Tag tokens covered by multi-word or single-word external approved terms.
        let mut is_ext_approved = vec![false; tokens.len()];
        let mut ei = 0usize;
        while ei < tokens.len() {
            if let Some((span_len, _)) = ext_approved_trie.longest_match(&masked, &tokens, ei) {
                for flag in &mut is_ext_approved[ei..ei + span_len] {
                    *flag = true;
                }
                ei += span_len;
                continue;
            }
            if ext_approved_single.contains(&tokens[ei].key) {
                is_ext_approved[ei] = true;
            }
            ei += 1;
        }

        // Multi-word and single-word word/phrase rules.
        let mut covered_banned = vec![false; tokens.len()];
        let mut covered_style = vec![false; tokens.len()];

        let mut i = 0usize;
        while i < tokens.len() {
            // STE-002 multi-word glossary banned terms (win over Technical Names).
            if let Some((span_len, _)) = glossary_banned_trie.longest_match(&masked, &tokens, i)
                && span_len > 1
            {
                emit_phrase_banned(
                    rel_path,
                    prose,
                    &tokens[i..i + span_len],
                    &replacements,
                    true,
                    &mut diagnostics,
                );
                for flag in &mut covered_banned[i..i + span_len] {
                    *flag = true;
                }
                i += span_len;
                continue;
            }
            if let Some((span_len, _)) = secondary_banned_trie.longest_match(&masked, &tokens, i)
                && span_len > 1
            {
                emit_phrase_banned(
                    rel_path,
                    prose,
                    &tokens[i..i + span_len],
                    &replacements,
                    false,
                    &mut diagnostics,
                );
                for flag in &mut covered_banned[i..i + span_len] {
                    *flag = true;
                }
                i += span_len;
                continue;
            }
            // STE-008 multi-word idioms.
            if let Some((span_len, _)) = style_trie.longest_match(&masked, &tokens, i)
                && span_len > 1
                && !is_tn[i..i + span_len].iter().all(|&f| f)
                && !is_ext_approved[i..i + span_len].iter().all(|&f| f)
            {
                let start = tokens[i].start;
                let end = tokens[i + span_len - 1].end;
                let excerpt = slice_exact(prose, start, end);
                diagnostics.push(SteDiagnostic {
                    rule_id: "STE-008".to_owned(),
                    severity: LintSeverity::Warning,
                    rel_path: rel_path.to_owned(),
                    start: ByteOffset(start as u64),
                    end: ByteOffset(end as u64),
                    excerpt: excerpt.clone(),
                    message: format!("Do not use idiom '{excerpt}' in technical prose."),
                    suggestion: Some("Use literal technical language.".to_owned()),
                });
                for flag in &mut covered_style[i..i + span_len] {
                    *flag = true;
                }
                i += span_len;
                continue;
            }
            i += 1;
        }

        // Single-token checks (STE-001 -> STE-002 -> STE-008 -> STE-003).
        for (idx, tok) in tokens.iter().enumerate() {
            let excerpt = slice_exact(prose, tok.start, tok.end);
            let abs_start = ByteOffset(tok.start as u64);
            let abs_end = ByteOffset(tok.end as u64);

            // STE-001: Contractions run before Technical Name exemptions.
            if CONTRACTIONS.contains(&tok.key.as_str()) {
                diagnostics.push(SteDiagnostic {
                    rule_id: "STE-001".to_owned(),
                    severity: LintSeverity::Error,
                    rel_path: rel_path.to_owned(),
                    start: abs_start,
                    end: abs_end,
                    excerpt: excerpt.clone(),
                    message: format!("ASD-STE100 forbids contraction '{excerpt}'."),
                    suggestion: Some("Write the full uncontracted form.".to_owned()),
                });
                continue;
            }

            if covered_banned[idx] {
                continue;
            }

            // STE-002: Glossary banned terms win over Technical Names.
            if glossary_banned_single.contains(&tok.key) {
                let suggestion = replacements.get(&tok.key).map(|r| format!("Use '{r}'."));
                diagnostics.push(SteDiagnostic {
                    rule_id: "STE-002".to_owned(),
                    severity: LintSeverity::Error,
                    rel_path: rel_path.to_owned(),
                    start: abs_start,
                    end: abs_end,
                    excerpt: excerpt.clone(),
                    message: format!("Glossary bans term '{excerpt}'."),
                    suggestion,
                });
                continue;
            }
            if secondary_banned_single.contains(&tok.key) {
                let suggestion = replacements.get(&tok.key).map(|r| format!("Use '{r}'."));
                diagnostics.push(SteDiagnostic {
                    rule_id: "STE-002".to_owned(),
                    severity: LintSeverity::Error,
                    rel_path: rel_path.to_owned(),
                    start: abs_start,
                    end: abs_end,
                    excerpt: excerpt.clone(),
                    message: format!("Term '{excerpt}' violates controlled vocabulary."),
                    suggestion,
                });
                continue;
            }

            if is_tn[idx] || is_ext_approved[idx] {
                continue;
            }

            // STE-008: Single-word promotional adjectives, decorative adverbs, and slang.
            if !covered_style[idx] && style_single.contains(&tok.key) {
                diagnostics.push(SteDiagnostic {
                    rule_id: "STE-008".to_owned(),
                    severity: LintSeverity::Warning,
                    rel_path: rel_path.to_owned(),
                    start: abs_start,
                    end: abs_end,
                    excerpt: excerpt.clone(),
                    message: format!(
                        "Style term '{excerpt}' does not fit objective technical prose."
                    ),
                    suggestion: Some("Remove decorative wording or use a plain fact.".to_owned()),
                });
                continue;
            }

            // STE-003: Progressive -ing verbs (Technical Verbs do not exempt -ing).
            if tok.key.len() > 5
                && tok.key.ends_with("ing")
                && tok.key.bytes().all(|b| b.is_ascii_lowercase())
                && !ING_ALLOWLIST.contains(&tok.key.as_str())
            {
                diagnostics.push(SteDiagnostic {
                    rule_id: "STE-003".to_owned(),
                    severity: LintSeverity::Warning,
                    rel_path: rel_path.to_owned(),
                    start: abs_start,
                    end: abs_end,
                    excerpt: excerpt.clone(),
                    message: format!(
                        "Possible progressive -ing verb '{excerpt}' outside Technical Names."
                    ),
                    suggestion: Some("Use simple tense or declare a Technical Name.".to_owned()),
                });
            }
        }

        // STE-006: Noun clusters (> 3 contiguous candidate noun tokens within a clause).
        check_noun_clusters(
            rel_path,
            prose,
            &masked,
            &tokens,
            &is_tn,
            &tv_forms,
            &mut diagnostics,
        );

        // STE-007: Passive voice ([be_aux] [optional_adverb]? [past_participle]).
        check_passive_voice(
            rel_path,
            prose,
            &masked,
            &tokens,
            &is_tn,
            &tv_past_forms,
            &mut diagnostics,
        );

        // STE-004 / STE-005: Sentence length checks with dot-aware boundaries.
        check_block_sentence_lengths(rel_path, prose, &masked, &block, &mut diagnostics);
    }

    diagnostics.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.start.0.cmp(&b.start.0))
            .then_with(|| a.end.0.cmp(&b.end.0))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });
    diagnostics
}

fn check_noun_clusters(
    rel_path: &str,
    prose: &str,
    masked: &str,
    tokens: &[Token],
    is_tn: &[bool],
    tv_forms: &BTreeSet<String>,
    out: &mut Vec<SteDiagnostic>,
) {
    let mut i = 0usize;
    while i < tokens.len() {
        if !is_candidate_noun(&tokens[i], is_tn[i], tv_forms) {
            i += 1;
            continue;
        }
        let run_start = i;
        i += 1;
        while i < tokens.len()
            && is_candidate_noun(&tokens[i], is_tn[i], tv_forms)
            && gap_is_whitespace_only(masked, tokens[i - 1].end, tokens[i].start)
        {
            i += 1;
        }
        let run_len = i - run_start;
        if run_len >= 4 {
            let start = tokens[run_start].start;
            let end = tokens[i - 1].end;
            let excerpt = slice_exact(prose, start, end);
            out.push(SteDiagnostic {
                rule_id: "STE-006".to_owned(),
                severity: LintSeverity::Warning,
                rel_path: rel_path.to_owned(),
                start: ByteOffset(start as u64),
                end: ByteOffset(end as u64),
                excerpt: excerpt.clone(),
                message: format!("Noun cluster '{excerpt}' has {run_len} words (limit: 3)."),
                suggestion: Some(
                    "Break the cluster with prepositions or declare a Technical Name.".to_owned(),
                ),
            });
        }
    }
}

fn is_candidate_noun(tok: &Token, is_tn: bool, tv_forms: &BTreeSet<String>) -> bool {
    if is_tn || !tok.is_alpha_word || tv_forms.contains(&tok.key) {
        return false;
    }
    let k = tok.key.as_str();
    if k.len() < 2
        || k.contains('.')
        || k.contains('\'')
        || k.contains('_')
        || k.contains('-')
        || k.bytes().any(|b| b.is_ascii_digit())
    {
        return false;
    }
    if k.ends_with("ly") || k.ends_with("ing") || k.ends_with("ed") {
        return false;
    }
    !NON_NOUN_WORDS.contains(&k)
}

fn check_passive_voice(
    rel_path: &str,
    prose: &str,
    masked: &str,
    tokens: &[Token],
    is_tn: &[bool],
    tv_past_forms: &BTreeSet<String>,
    out: &mut Vec<SteDiagnostic>,
) {
    let mut i = 0usize;
    while i + 1 < tokens.len() {
        if !BE_AUXILIARIES.contains(&tokens[i].key.as_str()) {
            i += 1;
            continue;
        }
        let mut p = i + 1;
        if !gap_is_whitespace_only(masked, tokens[i].end, tokens[p].start) {
            i += 1;
            continue;
        }
        if PASSIVE_ADVERBS.contains(&tokens[p].key.as_str()) && p + 1 < tokens.len() {
            if !gap_is_whitespace_only(masked, tokens[p].end, tokens[p + 1].start) {
                i += 1;
                continue;
            }
            p += 1;
        }
        let part = &tokens[p];
        let is_participle = !is_tn[p]
            && (PASSIVE_PARTICIPLES.contains(&part.key.as_str())
                || tv_past_forms.contains(&part.key));
        if is_participle {
            let start = tokens[i].start;
            let end = part.end;
            let excerpt = slice_exact(prose, start, end);
            out.push(SteDiagnostic {
                rule_id: "STE-007".to_owned(),
                severity: LintSeverity::Warning,
                rel_path: rel_path.to_owned(),
                start: ByteOffset(start as u64),
                end: ByteOffset(end as u64),
                excerpt: excerpt.clone(),
                message: format!("Possible passive voice '{excerpt}'."),
                suggestion: Some("Rewrite the sentence in active voice.".to_owned()),
            });
            i = p + 1;
            continue;
        }
        i += 1;
    }
}

fn check_block_sentence_lengths(
    rel_path: &str,
    prose: &str,
    masked: &str,
    block: &ProseBlock,
    out: &mut Vec<SteDiagnostic>,
) {
    let limit = if block.is_procedural { 20 } else { 25 };
    let rule_id = if block.is_procedural {
        "STE-005"
    } else {
        "STE-004"
    };
    let slice = &masked[block.start..block.end];
    let bytes = slice.as_bytes();
    let mut sent_start = 0usize;

    for (idx, ch) in slice.char_indices() {
        let is_term = matches!(ch, '.' | '!' | '?');
        let is_boundary = if is_term {
            // Closing emphasis, brackets, and quotes may follow the terminator.
            let after = skip_closing_marks(slice, idx + ch.len_utf8());
            match bytes.get(after) {
                None => true,
                Some(b' ' | b'\t' | b'\r' | b'\n') => {
                    !is_known_abbreviation(&slice[sent_start..=idx], &slice[after..])
                }
                Some(_) => false,
            }
        } else {
            idx + ch.len_utf8() == slice.len()
        };

        if is_boundary {
            let raw_end = idx + ch.len_utf8();
            let (ts, te) = trim_ascii_whitespace_range(
                masked,
                block.start + sent_start,
                block.start + raw_end,
            );
            if ts < te {
                let sent_text = &masked[ts..te];
                let count = sent_text
                    .split_whitespace()
                    .filter(|w| w.bytes().any(|b| b.is_ascii_alphanumeric()))
                    .count();
                if count > limit {
                    let excerpt = slice_exact(prose, ts, te);
                    out.push(SteDiagnostic {
                        rule_id: rule_id.to_owned(),
                        severity: LintSeverity::Warning,
                        rel_path: rel_path.to_owned(),
                        start: ByteOffset(ts as u64),
                        end: ByteOffset(te as u64),
                        excerpt,
                        message: format!("Sentence has {count} words (limit: {limit})."),
                        suggestion: Some("Split into shorter active-voice sentences.".to_owned()),
                    });
                }
            }
            sent_start = raw_end;
        }
    }
}

/// Returns the byte offset after a run of closing Markdown emphasis marks, brackets, and quotes.
fn skip_closing_marks(text: &str, from: usize) -> usize {
    let Some(rest) = text.get(from..) else {
        return from;
    };
    let run = rest
        .char_indices()
        .find(|&(_, c)| {
            !matches!(
                c,
                '*' | '_' | '"' | '\'' | ')' | ']' | '\u{2019}' | '\u{201D}'
            )
        })
        .map_or(rest.len(), |(i, _)| i);
    from + run
}

/// Reports whether `sent_prefix` ends with an abbreviation that does not end the sentence.
///
/// `no.` counts only before a digit, as in `No. 5`. Before a word it ends the sentence.
fn is_known_abbreviation(sent_prefix: &str, rest: &str) -> bool {
    let bytes = sent_prefix.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let trimmed = &bytes[..end];
    for abbr in [
        b"e.g.".as_slice(),
        b"i.e.".as_slice(),
        b"vs.".as_slice(),
        b"etc.".as_slice(),
        b"cf.".as_slice(),
        b"no.".as_slice(),
    ] {
        if trimmed.len() >= abbr.len() {
            let start = trimmed.len() - abbr.len();
            if trimmed[start..].eq_ignore_ascii_case(abbr)
                && (start == 0 || !trimmed[start - 1].is_ascii_alphanumeric())
            {
                return abbr != b"no."
                    || rest.trim_start().starts_with(|c: char| c.is_ascii_digit());
            }
        }
    }
    false
}

fn segment_prose_blocks(masked: &str) -> Vec<ProseBlock> {
    let mut blocks = Vec::new();
    let bytes = masked.as_bytes();
    let mut offset = 0usize;
    let mut current: Option<ProseBlock> = None;

    for raw_line in masked.split('\n') {
        let line_start = offset;
        let line_no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_end = line_start + line_no_cr.len();
        offset += raw_line.len() + 1;

        let trimmed = line_no_cr.trim();
        if trimmed.is_empty() {
            if let Some(b) = current.take() {
                blocks.push(b);
            }
            continue;
        }

        if let Some((marker_len, is_bold_meta)) = parse_list_prefix(line_no_cr) {
            if let Some(b) = current.take() {
                blocks.push(b);
            }
            let content_start = line_start + marker_len;
            if !is_bold_meta && content_start < line_end {
                current = Some(ProseBlock {
                    start: content_start,
                    end: line_end,
                    is_procedural: true,
                });
            }
            continue;
        }

        if let Some(ref mut b) = current {
            b.end = line_end.min(bytes.len());
        } else {
            current = Some(ProseBlock {
                start: line_start,
                end: line_end.min(bytes.len()),
                is_procedural: false,
            });
        }
    }
    if let Some(b) = current {
        blocks.push(b);
    }
    blocks
}

fn parse_list_prefix(line: &str) -> Option<(usize, bool)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    // Unordered list marker (`- `, `* `, `+ `).
    if matches!(bytes[i], b'-' | b'*' | b'+')
        && bytes.get(i + 1).is_some_and(|&b| b == b' ' || b == b'\t')
    {
        let start = i + 2;
        let rest = line[start..].trim_start();
        let is_bold_meta = is_doc_header_meta(rest);
        return Some((start, is_bold_meta));
    }
    // Ordered list marker (`1. `, `2) `).
    let mut d = i;
    while d < bytes.len() && bytes[d].is_ascii_digit() {
        d += 1;
    }
    if d > i
        && bytes.get(d).is_some_and(|&b| b == b'.' || b == b')')
        && bytes.get(d + 1).is_some_and(|&b| b == b' ' || b == b'\t')
    {
        return Some((d + 2, false));
    }
    None
}

fn is_doc_header_meta(rest: &str) -> bool {
    let Some(inner) = rest.strip_prefix("**") else {
        return false;
    };
    let Some((key, _)) = inner.split_once(":**") else {
        return false;
    };
    matches!(
        key.trim(),
        "Author"
            | "Version"
            | "Status"
            | "Standard"
            | "Date"
            | "References"
            | "Owned Crates"
            | "Frozen ADRs"
            | "Cross-References"
            | "Toolchain"
    )
}

fn tokenize_block(masked: &str, block_start: usize, block_end: usize) -> Vec<Token> {
    let mut tokens = Vec::new();
    let slice = &masked[block_start..block_end];
    let bytes = slice.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && !is_token_byte_at(bytes, i) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let raw_start = i;
        while i < bytes.len() {
            let step = token_byte_step(bytes, i);
            if step == 0 {
                break;
            }
            i += step;
        }
        let mut s = raw_start;
        let mut e = i;
        // Trim leading and trailing ASCII quotes, hyphens, dots, and U+2019 until stable.
        loop {
            let prev_s = s;
            let prev_e = e;
            if s < e && matches!(bytes[s], b'\'' | b'-' | b'.') {
                s += 1;
            } else if s + 3 <= e && &bytes[s..s + 3] == b"\xe2\x80\x99" {
                s += 3;
            }
            if e > s && matches!(bytes[e - 1], b'\'' | b'-' | b'.') {
                e -= 1;
            } else if e >= s + 3 && &bytes[e - 3..e] == b"\xe2\x80\x99" {
                e -= 3;
            }
            if s == prev_s && e == prev_e {
                break;
            }
        }
        if s >= e {
            continue;
        }
        let raw_tok = &slice[s..e];
        if let Some(key) = normalize_token_key(raw_tok) {
            let is_alpha_word = key.bytes().all(|b| b.is_ascii_alphabetic());
            tokens.push(Token {
                start: block_start + s,
                end: block_start + e,
                key,
                is_alpha_word,
            });
        }
    }
    tokens
}

fn is_token_byte_at(bytes: &[u8], i: usize) -> bool {
    token_byte_step(bytes, i) > 0
}

fn token_byte_step(bytes: &[u8], i: usize) -> usize {
    let b = bytes[i];
    if b.is_ascii_alphanumeric() || matches!(b, b'\'' | b'-' | b'_' | b'.') {
        return 1;
    }
    // Treat UTF-8 right single quotation mark U+2019 as an internal apostrophe for STE-001.
    if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"\xe2\x80\x99" {
        return 3;
    }
    0
}

fn normalize_token_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|c: char| {
        matches!(
            c,
            '\'' | '\u{2019}' | '-' | '.' | ',' | ';' | ':' | '!' | '?'
        )
    });
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.replace('\u{2019}', "'").to_ascii_lowercase();
    Some(normalized)
}

fn normalize_phrase_key(raw: &str) -> Option<String> {
    let parts: Vec<String> = raw
        .split_whitespace()
        .filter_map(normalize_token_key)
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn insert_phrase_or_single(term: &str, trie: &mut PhraseTrie, single: &mut BTreeSet<String>) {
    let parts: Vec<String> = term
        .split_whitespace()
        .filter_map(normalize_token_key)
        .collect();
    if parts.len() == 1 {
        single.insert(parts[0].clone());
    } else if parts.len() > 1 {
        trie.insert(term, term.to_owned());
    }
}

fn build_technical_verb_forms(verbs: &BTreeSet<String>) -> BTreeSet<String> {
    let mut forms = BTreeSet::new();
    for v in verbs {
        let Some(base) = normalize_token_key(v) else {
            continue;
        };
        forms.insert(base.clone());
        forms.insert(format!("{base}s"));
        forms.insert(format!("{base}es"));
        if base.ends_with('e') {
            forms.insert(format!("{base}d"));
        } else {
            forms.insert(format!("{base}ed"));
        }
        if let Some(stem) = base.strip_suffix('y') {
            forms.insert(format!("{stem}ies"));
            forms.insert(format!("{stem}ied"));
        }
    }
    forms
}

fn build_technical_verb_past_forms(verbs: &BTreeSet<String>) -> BTreeSet<String> {
    let mut forms = BTreeSet::new();
    for v in verbs {
        let Some(base) = normalize_token_key(v) else {
            continue;
        };
        if base.ends_with('e') {
            forms.insert(format!("{base}d"));
        } else {
            forms.insert(format!("{base}ed"));
        }
        if let Some(stem) = base.strip_suffix('y') {
            forms.insert(format!("{stem}ied"));
        }
    }
    forms
}

fn gap_is_whitespace_only(masked: &str, end_prev: usize, start_next: usize) -> bool {
    if end_prev > start_next || start_next > masked.len() {
        return false;
    }
    masked.as_bytes()[end_prev..start_next]
        .iter()
        .all(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn trim_ascii_whitespace_range(s: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    let bytes = s.as_bytes();
    while start < end && matches!(bytes[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    (start, end)
}

fn slice_exact(src: &str, start: usize, end: usize) -> String {
    src.get(start..end).unwrap_or_default().to_owned()
}

fn emit_phrase_banned(
    rel_path: &str,
    prose: &str,
    span: &[Token],
    replacements: &BTreeMap<String, String>,
    from_glossary: bool,
    out: &mut Vec<SteDiagnostic>,
) {
    let start = span[0].start;
    let end = span[span.len() - 1].end;
    let excerpt = slice_exact(prose, start, end);
    let phrase_key = span
        .iter()
        .map(|t| t.key.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let suggestion = replacements.get(&phrase_key).map(|r| format!("Use '{r}'."));
    let message = if from_glossary {
        format!("Glossary bans term '{excerpt}'.")
    } else {
        format!("Phrase '{excerpt}' violates controlled vocabulary.")
    };
    out.push(SteDiagnostic {
        rule_id: "STE-002".to_owned(),
        severity: LintSeverity::Error,
        rel_path: rel_path.to_owned(),
        start: ByteOffset(start as u64),
        end: ByteOffset(end as u64),
        excerpt,
        message,
        suggestion,
    });
}
