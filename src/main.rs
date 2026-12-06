const ALPHABET: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const BLACKLIST_SALT: &str = "z01qncdivwj98uxrs8shh0k9goljif6r4l6m9529iocd6lxrewg3c8fr9vcdte29";

const BLACKLIST: [&str; 41] = [
    "5758257503E28D628E6943DC7D214A5B1BC9652B","88DC1A32AA3B1202B2C74E917815FDDA63E8FF78","A995C4C6284E37E037EA89C8243A028080C93EFE","6D053B87D96FA7A170ABD4003BBE042DAF04A7E1","AE0050C25646AF00E97D20E66DCD35A0241F076D",
    "44261952E14AEB5E3E159E083D732CDA6C5DD049","AA04FF4349362CB6A59A986535F63BC69AB1AB82","BB010D6D0F1735D64FD6F4D327853154424471C8","C2C89442C85746FB341D1F04A81405C553634818","C7A7B4A58CDEDECB5E428ACFDB7A07DD872CCCD5",
    "732CCE056C150BA35BC1F30C0277A03B330ACC6B","B73A65A53E3A5EED8CC4B1EB85C2527BA301CCC3","DCA0F0C993F30D081E3955800076E07EA8C4B97A","C79A89C467AEB265D71ACBB744E4A0A5C2B8E8A2","5D2D20C218825906E3DE6C0B92912C238E33F12A",
    "BCCFF9904D756D8386AD4BA8ECC2906A0A98343C","5CC8064B03B914EBEE695D71148F09B2E5842A61","11F7208230C221A36B05DB639EAD9B2B58075F6B","338A7F5F0A085B6DDD2336333A28A6374F3DB98C","7C6DC7178EE0677D1710E53D9D6675FE97B5A55A",
    "E166C56B43AB7DAD573B31AB9436CCF1DBEACB2D","0E4353313A57E2F35B45E5C32FC3BCBDC1E33314","A4C753227F2D38B96D9A9069817D8B87A22F0013","661B87E875726AC1DE4D025623626253D135A9F5","6C6EB4064C4081D25843E686D8558FE5E76D2B2D",
    "EBBA7073E82165DBB326FE702FA68E445EFB354D","F22CAD7BA69AB9CA3D5C53F76D736D920B5FAFC8","8C235F0361E9F627D0232ECF4DBA088E5BB76DA0","93232A092CBBAE98C2DAF0806A294C397C62734A","4AC5975BF2BEF8004CFC5A718E3A12029B722255",
    "952B5AF8EC08D7AEF9AE01AD035DABB879B74BC5","23CE1EEB24875D71C1D8A28627D9AC7661BCB8BA","DC1D79582CEF278B2C76E1723736AB1235D91991","5AEF3C4FF278930197F8957055E53F0DED08B6DC","2BD023503193681963595391682BA59ABD8A3DDB",
    "30F18D9C2255483C2CFA2F4FDA246D35100D0B97","3F5E3CDBCB2E7C17B9A2A11513BC2E4DED03375C","8851E7AE78AA9574D93F6DA2BE44AE48214ED940","AC210134F4468267C10DAE267BE8D6AA94FFE1EF","B6DBDFCA8F4222137C9E1F8CDE219CA3CD4E2CA9",
    "9D98438EF116C220B34F5ABC406B0CEA1AB9D046",
];

// ----------------------------------------------------------------------------- SHA1

const SHA1_INIT: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];

fn sha1_compress(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
    for (i, &word) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
            _ => (b ^ c ^ d, 0xCA62C1D6),
        };
        let tmp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = tmp;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
}

fn sha1_into(out: &mut [u8; 20], data: &[u8]) {
    let mut h = SHA1_INIT;
    let mut block = [0u8; 64];
    let mut used = 0;

    for &byte in data {
        block[used] = byte;
        used += 1;
        if used == 64 {
            sha1_compress(&mut h, &block);
            block.fill(0);
            used = 0;
        }
    }

    block[used] = 0x80;
    used += 1;
    if used > 56 {
        sha1_compress(&mut h, &block);
        block.fill(0);
        used = 0;
    }
    block[used..56].fill(0);
    block[56..].copy_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    sha1_compress(&mut h, &block);

    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    sha1_into(&mut out, data);
    out
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn sha1_hex(data: &[u8]) -> String {
    let h = sha1(data);
    let mut s = String::with_capacity(40);
    for b in h {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

// ------------------------------------------------------------------ key validation

const GROUP_LEN: usize = 4;
const O4AK_PREFIX: &str = "O4AK";

/// Prepare(s) = ASCII( s + 中間語 + SEP + "Wood" + 末尾語 )
fn write_prepare(out: &mut Vec<u8>, s: &[u8]) {
    let len = s.len();
    let middle: &[u8] = match len {
        0..=3 => b"Not",
        4..=47 => b"Salty",
        _ => b"Course",
    };
    let tail: &[u8] = match s.first() {
        None => b"balloonfish",
        Some(b'-') => b"bluetickcoonhound",
        Some(_) => b"nymphbutterfly",
    };
    let sep = if len > 4 { b' ' } else { 0x19 };

    out.clear();
    out.reserve(len + middle.len() + 1 + 4 + tail.len());
    out.extend_from_slice(s);
    out.extend_from_slice(middle);
    out.push(sep);
    out.extend_from_slice(b"Wood");
    out.extend_from_slice(tail);
}

fn prepare(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    write_prepare(&mut out, s.as_bytes());
    out
}

fn prepare_blacklist(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + BLACKLIST_SALT.len());
    out.extend_from_slice(s.as_bytes());
    out.extend_from_slice(BLACKLIST_SALT.as_bytes());
    out
}

fn steam_postfix(steam_id: &str) -> String {
    sha1_hex(steam_id.as_bytes())
}

/// CleanUpKey: [\s\W]+ を除去して大文字化し、4 文字ごとに '-' を入れる
fn cleanup_key(value: &str) -> String {
    let stripped: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .flat_map(char::to_uppercase)
        .collect();
    let mut out = String::with_capacity(stripped.len() + stripped.len() / GROUP_LEN);
    for (i, c) in stripped.chars().enumerate() {
        if i > 0 && i % GROUP_LEN == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// ([0-9A-Z]{4}-)+[0-9A-Z]{4}
fn is_valid_format(v: &str) -> bool {
    v.contains('-') && v.split('-').all(is_group)
}

fn is_group(group: &str) -> bool {
    group.len() == GROUP_LEN
        && group
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

fn checksum_target(hash: &str) -> String {
    let base = if hash.len() > 6 { 20 } else { 10 };
    format!("{:05X}", base * hash.len() as i32 * 25 + 395)
}

fn test_key_checksum(hash: &str) -> bool {
    hash.chars()
        .skip(2)
        .take(5)
        .eq(checksum_target(hash).chars())
}

/// SHA1 hex の [2..7] == "04FAB" をバイト列で直接判定する
fn has_target_checksum(digest: &[u8; 20]) -> bool {
    digest[1] == 0x04 && digest[2] == 0xFA && digest[3] >> 4 == 0x0B
}

fn is_blacklisted(hash: &str) -> bool {
    BLACKLIST.contains(&hash)
}

fn check_key(value: &str, steam_id: Option<&str>) -> bool {
    if value.is_empty() || !is_valid_format(value) {
        return false;
    }

    let mut valid = test_key_checksum(&sha1_hex(&prepare(value)));

    if !valid
        && let (Some(steam), Some(prefix)) = (steam_id, value.get(..O4AK_PREFIX.len()))
        && prefix.eq_ignore_ascii_case(O4AK_PREFIX)
    {
        let body = value[O4AK_PREFIX.len()..].trim_start_matches('-');
        let prepared = format!("{}{}", body, steam_postfix(steam));
        valid = test_key_checksum(&sha1_hex(&prepare(&prepared)));
    }

    valid && !is_blacklisted(&sha1_hex(&prepare_blacklist(value)))
}

// ------------------------------------------------------------------------ generation

const FREE_SPACE: u64 = 2_821_109_907_456;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(if seed == 0 { 0x9E3779B97F4A7C15 } else { seed })
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn random_group(rng: &mut Rng) -> String {
    (0..GROUP_LEN)
        .map(|_| ALPHABET[rng.below(ALPHABET.len() as u64) as usize] as char)
        .collect()
}

const SUFFIX_LEN: usize = 8;

fn push_base36(out: &mut String, value: u64) {
    let mut chars = [b'0'; SUFFIX_LEN];
    let mut v = value;
    for i in (0..SUFFIX_LEN).rev() {
        chars[i] = ALPHABET[(v % 36) as usize];
        v /= 36;
    }
    for &c in &chars[..GROUP_LEN] {
        out.push(c as char);
    }
    out.push('-');
    for &c in &chars[GROUP_LEN..] {
        out.push(c as char);
    }
}

struct KeySeed {
    prefix: String,
    free_start: u64,
}

fn next_key_seed(rng: &mut Rng, groups: usize, steam_id: Option<&str>) -> KeySeed {
    let bound = steam_id.is_some();
    let prefix_groups = if bound {
        groups - 3
    } else {
        groups - 2
    };

    let mut parts = Vec::with_capacity(prefix_groups + usize::from(bound));
    if bound {
        parts.push(O4AK_PREFIX.to_string());
    }
    parts.extend((0..prefix_groups).map(|_| random_group(rng)));
    let prefix = parts.join("-");

    // 36^8 の空き領域からランダムに開始し、base36() が 8 桁に収まるよう余白を残す
    let free_start = rng.below(FREE_SPACE - 100_000_000);
    KeySeed { prefix, free_start }
}

fn generate_key(seed: &KeySeed, steam_id: Option<&str>) -> String {
    let mut candidate = String::with_capacity(seed.prefix.len() + SUFFIX_LEN + 2);
    let mut prepared = Vec::with_capacity(seed.prefix.len() + SUFFIX_LEN + 34);
    let mut digest = [0u8; 20];
    let mut bound_input = String::with_capacity(64);
    let mut bound_prepared = Vec::with_capacity(96);
    let mut bound_digest = [0u8; 20];
    let postfix = steam_id.map(steam_postfix);
    let mut i = 0u64;

    loop {
        candidate.clear();
        candidate.push_str(&seed.prefix);
        candidate.push('-');
        push_base36(&mut candidate, seed.free_start.wrapping_add(i));

        write_prepare(&mut prepared, candidate.as_bytes());
        sha1_into(&mut digest, &prepared);
        let simple_ok = has_target_checksum(&digest);

        let bound_ok = if let Some(postfix) = postfix.as_deref()
            && candidate.starts_with(O4AK_PREFIX)
        {
            let body = candidate[O4AK_PREFIX.len()..].trim_start_matches('-');
            bound_input.clear();
            bound_input.push_str(body);
            bound_input.push_str(postfix);
            write_prepare(&mut bound_prepared, bound_input.as_bytes());
            sha1_into(&mut bound_digest, &bound_prepared);
            has_target_checksum(&bound_digest)
        } else {
            false
        };

        if (simple_ok || bound_ok) && check_key(&candidate, steam_id) {
            return candidate;
        }
        i = i.wrapping_add(1);
    }
}

// ------------------------------------------------------------------------ verify mode

fn verify_key(raw: &str, steam_id: Option<&str>) -> i32 {
    let cleaned = cleanup_key(raw);
    let format_ok = is_valid_format(&cleaned);
    let simple_hash = sha1_hex(&prepare(&cleaned));
    let simple_ok = format_ok && test_key_checksum(&simple_hash);

    let mut bound_result: Option<(bool, String)> = None;
    if format_ok
        && let (Some(steam), Some(prefix)) = (steam_id, cleaned.get(..O4AK_PREFIX.len()))
        && prefix.eq_ignore_ascii_case(O4AK_PREFIX)
    {
        let postfix = steam_postfix(steam);
        let body = cleaned[O4AK_PREFIX.len()..].trim_start_matches('-');
        let prepared = format!("{}{}", body, postfix);
        let ok = test_key_checksum(&sha1_hex(&prepare(&prepared)));
        bound_result = Some((ok, postfix));
    }

    let blacklist_hash = sha1_hex(&prepare_blacklist(&cleaned));
    let blacklisted = is_blacklisted(&blacklist_hash);
    let valid = check_key(&cleaned, steam_id);

    println!("Key:          {}", cleaned);
    if cleaned != raw {
        println!("Raw input:    {}", raw);
    }
    println!("Groups:       {}", cleaned.split('-').count());
    println!("Format:       {}", if format_ok { "OK" } else { "FAIL" });
    println!(
        "Simple check: {}  (SHA1 {}, bits[2..7] = {}, target 04FAB)",
        if simple_ok { "PASS" } else { "FAIL" },
        simple_hash,
        &simple_hash[2..7]
    );
    match bound_result {
        Some((ok, postfix)) => println!(
            "O4AK check:   {}  (postfix {})",
            if ok { "PASS" } else { "FAIL" },
            postfix
        ),
        None => {
            if steam_id.is_some() {
                println!("O4AK check:   n/a (not an O4AK key)");
            }
        }
    }
    println!(
        "Blacklist:    {}  (SHA1 {})",
        if blacklisted { "BLACKLISTED" } else { "clean" },
        blacklist_hash
    );
    println!("Verdict:      {}", if valid { "VALID" } else { "INVALID" });
    if valid { 0 } else { 2 }
}

// ------------------------------------------------------------------------------- CLI

struct Config {
    count: usize,
    groups: usize,
    steam_id: Option<String>,
    seed: Option<u64>,
    verify: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            count: 1,
            groups: 6,
            steam_id: None,
            seed: None,
            verify: None,
        }
    }
}

fn take_value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value for {}", flag))
}

fn parse_args(args: &[String]) -> Result<Option<Config>, String> {
    let mut config = Config::default();
    let mut i = 0;

    while i < args.len() {
        let flag = args[i].to_lowercase();
        match flag.as_str() {
            "-n" | "--count" => {
                config.count = take_value(args, &mut i, &flag)?
                    .parse()
                    .map_err(|_| "count must be a number".to_string())?;
            }
            "-groups" | "--groups" => {
                config.groups = take_value(args, &mut i, &flag)?
                    .parse()
                    .map_err(|_| "groups must be a number".to_string())?;
            }
            "-steam" | "--steam" => {
                config.steam_id = Some(take_value(args, &mut i, &flag)?.trim().to_string());
            }
            "-seed" | "--seed" => {
                config.seed = Some(parse_seed(take_value(args, &mut i, &flag)?));
            }
            "-verify" | "--verify" => {
                config.verify = Some(take_value(args, &mut i, &flag)?.to_string());
            }
            "-quiet" | "--quiet" => {}
            "-h" | "-?" | "--help" => return Ok(None),
            other => return Err(format!("Unknown argument: {}", other)),
        }
        i += 1;
    }

    Ok(Some(config))
}

fn parse_seed(s: &str) -> u64 {
    if let Ok(v) = s.parse::<u64>() {
        return v;
    }
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn system_seed() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn print_usage() {
    eprintln!(
        "Usage: accmkeygen.exe [options]

  -n <count>            number of keys to generate (default 1)
  -groups <n>           groups of 4 chars per key (default 6, min 2; min 3 with -steam)
  -steam <steamid>      generate a Steam-bound \"O4AK\" key for this Steam64 ID
  -seed <value>         deterministic generation (u64 or any string)
  -verify <key>         verify a key locally (combine with -steam for O4AK keys)
  -h                    this help"
    );
}

fn run(config: Config) -> i32 {
    if let Some(key) = config.verify.as_deref() {
        return verify_key(key, config.steam_id.as_deref());
    }

    let min_groups = if config.steam_id.is_some() { 3 } else { 2 };
    if config.groups < min_groups {
        eprintln!("Groups must be >= {}", min_groups);
        return 1;
    }
    let steam = config.steam_id.as_deref();
    let mut rng = Rng::new(config.seed.unwrap_or_else(system_seed));
    let seeds: Vec<KeySeed> = (0..config.count)
        .map(|_| next_key_seed(&mut rng, config.groups, steam))
        .collect();

    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(8);
    let keys: Vec<String> = if seeds.len() <= 1 || workers == 1 {
        seeds.iter().map(|s| generate_key(s, steam)).collect()
    } else {
        std::thread::scope(|scope| {
            let handles: Vec<_> = seeds
                .iter()
                .map(|s| scope.spawn(move || generate_key(s, steam)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        })
    };

    for key in keys {
        println!("{}", key);
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(None) => print_usage(),
        Ok(Some(config)) => std::process::exit(run(config)),
        Err(message) => {
            eprintln!("{}\n", message);
            print_usage();
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known_vectors() {
        assert_eq!(sha1_hex(b""), "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709");
        assert_eq!(sha1_hex(b"abc"), "A9993E364706816ABA3E25717850C26C9CD0D89D");
    }

    #[test]
    fn digest_check_matches_hex_check() {
        for i in 0..1000u64 {
            let data = format!("key-{}", i);
            assert_eq!(
                has_target_checksum(&sha1(data.as_bytes())),
                test_key_checksum(&sha1_hex(data.as_bytes()))
            );
        }
    }

    #[test]
    fn prepare_uses_expected_words_and_separator() {
        assert_eq!(prepare(""), b"Not\x19Woodballoonfish");
        assert_eq!(prepare("-"), b"-Not\x19Woodbluetickcoonhound");
        assert_eq!(prepare("ABC"), b"ABCNot\x19Woodnymphbutterfly");
        assert_eq!(prepare("ABCD"), b"ABCDSalty\x19Woodnymphbutterfly");
        assert_eq!(prepare("ABCDE"), b"ABCDESalty Woodnymphbutterfly");
        let long = "X".repeat(48);
        assert_eq!(
            prepare(&long),
            format!("{}Course Woodnymphbutterfly", long).into_bytes()
        );
    }

    #[test]
    fn cleanup_and_format() {
        assert_eq!(
            cleanup_key("yju4 i3ju-c1fo 751z+30aw z8hg"),
            "YJU4-I3JU-C1FO-751Z-30AW-Z8HG"
        );
        assert_eq!(cleanup_key("ab_cd"), "AB_C-D");
        assert!(is_valid_format("YJU4-I3JU"));
        assert!(!is_valid_format("YJU4"));
        assert!(!is_valid_format("YJU4-"));
        assert!(!is_valid_format("YJU-I3JU"));
        assert!(!is_valid_format("YJU4-i3JU"));
    }

    #[test]
    fn checksum_target_is_04fab() {
        assert_eq!(checksum_target(&sha1_hex(b"anything")), "04FAB");
        assert!(test_key_checksum(&sha1_hex(&prepare(
            "YJU4-I3JU-C1FO-751Z-30AW-Z8HG"
        ))));
        assert!(!test_key_checksum(&sha1_hex(&prepare("AAAA-AAAA"))));
    }

    #[test]
    fn deterministic_generation() {
        let mut rng = Rng::new(42);
        let seed = next_key_seed(&mut rng, 6, None);
        assert_eq!(generate_key(&seed, None), "YJU4-I3JU-C1FO-751Z-30AW-Z8HG");

        let mut rng = Rng::new(42);
        let steam = Some("76561198000000000");
        let seed = next_key_seed(&mut rng, 3, steam);
        assert_eq!(generate_key(&seed, steam), "O4AK-0KVQ-RKAI");
    }

    #[test]
    fn verification_verdicts() {
        assert!(check_key("YJU4-I3JU-C1FO-751Z-30AW-Z8HG", None));
        assert!(check_key("O4AK-0KVQ-RKAI", Some("76561198000000000")));
        assert!(!check_key("O4AK-0KVQ-RKAI", None));
        assert!(!check_key("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", None));
    }

    #[test]
    fn seed_parsing() {
        assert_eq!(parse_seed("42"), 42);
        assert_eq!(parse_seed("hello"), 0xA430D84680AABD0B);
    }

    #[test]
    fn quiet_flag_is_accepted() {
        let args: Vec<String> = ["-n", "3", "-quiet"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let config = parse_args(&args).unwrap().unwrap();
        assert_eq!(config.count, 3);
    }
}