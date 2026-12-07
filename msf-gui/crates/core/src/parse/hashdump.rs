//! Meterpreter `hashdump` parsing.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub user: String,
    pub rid: String,
    pub lm: String,
    pub ntlm: String,
}

fn is_hash(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses `user:rid:lm:ntlm:::` lines; anything else is ignored.
pub fn parse_hashdump(text: &str) -> Vec<Credential> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(':');
            let (user, rid, lm, ntlm) = (f.next()?, f.next()?, f.next()?, f.next()?);
            f.next()?; // a fifth field must follow the NTLM hash
            let valid = !user.is_empty()
                && !user.contains(char::is_whitespace)
                && !rid.is_empty()
                && rid.bytes().all(|b| b.is_ascii_digit())
                && is_hash(lm)
                && is_hash(ntlm);
            valid.then(|| Credential {
                user: user.to_owned(),
                rid: rid.to_owned(),
                lm: lm.to_owned(),
                ntlm: ntlm.to_owned(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lines_and_skips_noise() {
        let dump = "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n\
                    guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\r\n\
                    noise line without a hash\n";
        let creds = parse_hashdump(dump);
        assert_eq!(creds.len(), 2);
        assert_eq!(creds[0].user, "Administrator");
        assert_eq!(creds[0].rid, "500");
        assert_eq!(creds[0].ntlm.len(), 32);
        assert_eq!(creds[1].user, "guest");
    }

    #[test]
    fn rejects_malformed() {
        let h = "aad3b435b51404eeaad3b435b51404ee";
        assert!(parse_hashdump(&format!("u:1:{h}:{h}")).is_empty()); // no trailing colon
        assert!(parse_hashdump(&format!("u:x:{h}:{h}:::")).is_empty()); // bad rid
        assert!(parse_hashdump(&format!("u:1:{h}:zz{}:::", &h[2..])).is_empty()); // not hex
        assert!(parse_hashdump(&format!("two words:1:{h}:{h}:::")).is_empty());
    }
}
