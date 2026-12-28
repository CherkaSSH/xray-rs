use super::{
    HYBRID, X25519,
    tls13::{extension, message, vector},
};
use rand::{Rng, seq::SliceRandom};
use xray_common::{Result, XrayError};

// Keep the supported groups and key shares in lockstep. REALITY requires the
// hybrid share first, even with a target that ultimately selects X25519.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Profile {
    Chrome,
    Firefox,
    Safari,
    Ios,
    Android,
    Edge,
    Browser360,
    Qq,
    Randomized,
    RandomizedNoAlpn,
}

impl Profile {
    fn parse(name: &str) -> Result<Self> {
        let name = name.to_ascii_lowercase();
        let profile = match name.as_str() {
            "" | "chrome" | "hellochrome_auto" => Self::Chrome,
            "hellochrome_131"
            | "hellochrome_133"
            | "hellochrome_155"
            | "hellochrome_58"
            | "hellochrome_62"
            | "hellochrome_70"
            | "hellochrome_72"
            | "hellochrome_83"
            | "hellochrome_87"
            | "hellochrome_96"
            | "hellochrome_100"
            | "hellochrome_102"
            | "hellochrome_106_shuffle"
            | "hellochrome_120"
            | "hellochrome_100_psk"
            | "hellochrome_112_psk_shuf"
            | "hellochrome_114_padding_psk_shuf"
            | "hellochrome_115_pq"
            | "hellochrome_115_pq_psk"
            | "hellochrome_120_pq" => Self::Chrome,
            "firefox" | "hellofirefox_148" | "hellofirefox_auto" | "hellofirefox_55"
            | "hellofirefox_56" | "hellofirefox_63" | "hellofirefox_65" | "hellofirefox_99"
            | "hellofirefox_102" | "hellofirefox_105" | "hellofirefox_120" => Self::Firefox,
            "safari" | "hellosafari_auto" | "hellosafari_16_0" | "hellosafari_26_3" => Self::Safari,
            "ios" | "helloios_auto" | "helloios_11_1" | "helloios_12_1" | "helloios_13"
            | "helloios_14" => Self::Ios,
            "android" | "helloandroid_11_okhttp" => Self::Android,
            "edge" | "helloedge_auto" | "helloedge_85" | "helloedge_106" => Self::Edge,
            "360" | "hello360_auto" | "hello360_7_5" | "hello360_11_0" => Self::Browser360,
            "qq" | "helloqq_auto" | "helloqq_11_1" => Self::Qq,
            "randomized" | "hellorandomizedalpn" => Self::Randomized,
            "randomizednoalpn" | "hellorandomized" | "hellorandomizednoalpn" => {
                Self::RandomizedNoAlpn
            }
            "random" => {
                [Self::Chrome, Self::Firefox, Self::Safari][rand::thread_rng().gen_range(0..3)]
            }
            "unsafe" | "hellogolang" => {
                return Err(XrayError::Config(format!(
                    "invalid REALITY fingerprint: {name}"
                )));
            }
            _ => return Err(XrayError::Config("unknown REALITY fingerprint".into())),
        };
        Ok(profile)
    }

    fn firefox(self) -> bool {
        matches!(self, Self::Firefox)
    }

    fn randomized(self) -> bool {
        matches!(self, Self::Randomized | Self::RandomizedNoAlpn)
    }

    fn alpn(self) -> bool {
        !matches!(self, Self::RandomizedNoAlpn)
    }

    fn suites(self) -> &'static [u16] {
        match self {
            Self::Firefox => FIREFOX,
            Self::Safari | Self::Ios => SAFARI,
            _ => CHROME,
        }
    }

    fn order(self) -> Vec<u16> {
        match self {
            Self::Firefox => vec![0, 23, 0xff01, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28],
            Self::Safari | Self::Ios => {
                vec![0, 23, 0xff01, 10, 11, 16, 5, 13, 18, 51, 45, 43]
            }
            Self::Android | Self::Browser360 | Self::Qq => {
                vec![0, 23, 0xff01, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43]
            }
            Self::Chrome | Self::Edge | Self::Randomized | Self::RandomizedNoAlpn => {
                vec![0, 23, 0xff01, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 17613]
            }
        }
    }
}

const CHROME: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
const FIREFOX: &[u16] = &[
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const SAFARI: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
];
fn words(ids: &[u16]) -> Vec<u8> {
    ids.iter().flat_map(|id| id.to_be_bytes()).collect()
}
fn grease() -> u16 {
    0x0a0a + rand::thread_rng().gen_range(0..16) * 0x1010
}

pub(super) fn hello(
    profile: &str,
    name: &str,
    random: &[u8; 32],
    encapsulation: &[u8],
    hybrid: &[u8; 32],
    classical: &[u8; 32],
) -> Result<Vec<u8>> {
    let profile = Profile::parse(profile)?;
    if name.len() > 253 || name.as_bytes().contains(&0) {
        return Err(XrayError::Config("invalid REALITY serverName".into()));
    }
    let firefox = profile.firefox();
    let mut suites = profile.suites().to_vec();
    let mut order = profile.order();
    if profile.randomized() {
        suites[..3].shuffle(&mut rand::thread_rng());
    }
    if matches!(
        profile,
        Profile::Chrome
            | Profile::Android
            | Profile::Edge
            | Profile::Browser360
            | Profile::Qq
            | Profile::Randomized
            | Profile::RandomizedNoAlpn
    ) {
        order.shuffle(&mut rand::thread_rng());
    }
    let alpn = profile.alpn();
    let mut extensions = Vec::with_capacity(1536);
    let mut groups = vec![HYBRID, X25519, 23, 24];
    let mut shares = Vec::with_capacity(1280);
    let mut versions = vec![0x0304, 0x0303];
    let first = grease();
    if firefox {
        groups.extend([25, 256, 257]);
    } else {
        let group = grease();
        suites.insert(0, grease());
        groups.insert(0, group);
        versions.insert(0, grease());
        extension(&mut shares, group, &[0]);
        extension(&mut extensions, first, &[]);
    }
    shares.extend_from_slice(&HYBRID.to_be_bytes());
    shares.extend_from_slice(&((encapsulation.len() + 32) as u16).to_be_bytes());
    shares.extend_from_slice(encapsulation);
    shares.extend_from_slice(hybrid);
    extension(&mut shares, X25519, classical);
    let mut body = Vec::new();
    for id in order {
        if !alpn && matches!(id, 16 | 17613) {
            continue;
        }
        body.clear();
        match id {
            0 if name.is_empty() => continue,
            0 => {
                body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
                body.push(0);
                vector(&mut body, 2, name.as_bytes());
            }
            5 => body.extend_from_slice(&[1, 0, 0, 0, 0]),
            10 => vector(&mut body, 2, &words(&groups)),
            11 => body.extend_from_slice(&[1, 0]),
            13 => vector(
                &mut body,
                2,
                &words(if firefox {
                    &[
                        0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501,
                        0x0601,
                    ]
                } else {
                    &[
                        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807,
                    ]
                }),
            ),
            16 => vector(&mut body, 2, b"\x02h2\x08http/1.1"),
            28 => body.extend_from_slice(&[0x40, 0x01]),
            34 => vector(&mut body, 2, &words(&[0x0403, 0x0503, 0x0603, 0x0807])),
            43 => vector(&mut body, 1, &words(&versions)),
            45 => body.extend_from_slice(&[1, 1]),
            51 => vector(&mut body, 2, &shares),
            17613 => vector(&mut body, 2, b"\x02h2"),
            0xff01 => body.push(0),
            18 | 23 | 35 => {}
            _ => unreachable!("static fingerprint extension"),
        }
        extension(&mut extensions, id, &body);
    }
    if !firefox {
        extension(&mut extensions, first ^ 0x1010, &[0]);
    }
    let mut hello = Vec::with_capacity(128 + extensions.len());
    hello.extend_from_slice(&[3, 3]);
    hello.extend_from_slice(random);
    vector(&mut hello, 1, &[0; 32]);
    vector(&mut hello, 2, &words(&suites));
    hello.extend_from_slice(&[1, 0]);
    vector(&mut hello, 2, &extensions);
    Ok(message(1, &hello))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(profile: &str) -> Vec<u8> {
        hello(
            profile,
            "example.com",
            &[7; 32],
            &[1; 1220],
            &[2; 32],
            &[3; 32],
        )
        .unwrap()
    }

    #[test]
    fn all_upstream_fingerprints_are_accepted() {
        let names = [
            "",
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
            "randomizednoalpn",
            "hellofirefox_148",
            "hellochrome_131",
            "hellochrome_133",
            "hellochrome_155",
            "hellosafari_26_3",
            "hellorandomized",
            "hellorandomizedalpn",
            "hellorandomizednoalpn",
            "hellofirefox_auto",
            "hellofirefox_55",
            "hellofirefox_56",
            "hellofirefox_63",
            "hellofirefox_65",
            "hellofirefox_99",
            "hellofirefox_102",
            "hellofirefox_105",
            "hellofirefox_120",
            "hellochrome_auto",
            "hellochrome_58",
            "hellochrome_62",
            "hellochrome_70",
            "hellochrome_72",
            "hellochrome_83",
            "hellochrome_87",
            "hellochrome_96",
            "hellochrome_100",
            "hellochrome_102",
            "hellochrome_106_shuffle",
            "hellochrome_120",
            "helloios_auto",
            "helloios_11_1",
            "helloios_12_1",
            "helloios_13",
            "helloios_14",
            "helloandroid_11_okhttp",
            "helloedge_85",
            "helloedge_106",
            "helloedge_auto",
            "hellosafari_16_0",
            "hellosafari_auto",
            "hello360_auto",
            "hello360_7_5",
            "hello360_11_0",
            "helloqq_auto",
            "helloqq_11_1",
            "hellochrome_100_psk",
            "hellochrome_112_psk_shuf",
            "hellochrome_114_padding_psk_shuf",
            "hellochrome_115_pq",
            "hellochrome_115_pq_psk",
            "hellochrome_120_pq",
        ];
        for name in names {
            let bytes = sample(name);
            assert_eq!(bytes.first(), Some(&1), "{name}");
            assert!(bytes.len() > 100, "{name}");
        }
    }

    #[test]
    fn rejects_unsafe_golang_and_unknown() {
        for name in ["unsafe", "hellogolang", "nope", "hellochrome_999"] {
            let error = hello(
                name,
                "example.com",
                &[0; 32],
                &[0; 1220],
                &[0; 32],
                &[0; 32],
            )
            .unwrap_err();
            assert!(matches!(error, XrayError::Config(_)), "{name}");
        }
    }

    #[test]
    fn randomizednoalpn_omits_alpn() {
        let alpn = b"\x00\x10\x00\x0e\x00\x0c\x02h2";
        let bytes = sample("randomizednoalpn");
        assert!(!bytes.windows(alpn.len()).any(|w| w == alpn));
        let bytes = sample("chrome");
        assert!(bytes.windows(alpn.len()).any(|w| w == alpn));
    }
}
