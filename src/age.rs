//! Uses the age crate to encrypt, decrypt and rekey files

use std::{
    convert::Into,
    fs,
    io::{self, BufReader},
    path::Path,
};

use age::{
    armor::{ArmoredReader, ArmoredWriter, Format},
    cli_common::{
        file_io::{InputReader, OutputFormat, OutputWriter},
        ReadError, StdinGuard,
    },
    Decryptor,
};

use color_eyre::{
    eyre::{eyre, Result, WrapErr},
    Help,
};

use tempfile::NamedTempFile;

fn get_age_decryptor<P: AsRef<Path>>(
    path: P,
) -> Result<Decryptor<ArmoredReader<BufReader<InputReader>>>> {
    let s = path.as_ref().to_str().map(std::string::ToString::to_string);
    let input_reader = InputReader::new(s)?;
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(input_reader))?;

    if decryptor.is_scrypt() {
        Err(eyre!(String::from("Agenix does not support passphrases")))
    } else {
        Ok(decryptor)
    }
}

/// Parses recipients the same way `rage` does, resolving plugins as needed.
fn parse_recipients(public_keys: &[String]) -> Result<Vec<Box<dyn age::Recipient + Send>>> {
    age::cli_common::read_recipients(
        public_keys.to_vec(),
        vec![],
        vec![],
        None,
        &mut StdinGuard::new(false),
    )
    .map_err(|err| match err {
        ReadError::InvalidRecipient(recipient)
        | ReadError::InvalidRecipientEncoding { recipient, .. } => {
            eyre!("Invalid recipient: {recipient}")
                .with_suggestion(|| "Make sure you use a post-quantum, X25519, ssh-ed25519, or ssh-rsa public key, alternatively install an age plugin which supports your key")
        }
        err => err.into(),
    })
}

/// Returns the file paths to `$HOME/.ssh/{id_rsa,id_ed25519}` if each exists
fn get_default_identity_paths() -> Result<Vec<String>> {
    let home_path = home::home_dir().ok_or_else(|| eyre!("Could not determine home directory"))?;
    let ssh_dir = home_path.join(".ssh");

    let id_rsa = ssh_dir.join("id_rsa");
    let id_ed25519 = ssh_dir.join("id_ed25519");

    let filtered_paths = [id_rsa, id_ed25519]
        .iter()
        .filter(|x| x.exists())
        .filter_map(|x| x.to_str())
        .map(std::string::ToString::to_string)
        .collect();

    Ok(filtered_paths)
}

/// Get all the identities from the given paths and the default locations.
///
/// Default locations are `$HOME/.ssh/id_rsa` and `$HOME/.ssh/id_ed25519`.
pub(crate) fn get_identities(identity_paths: &[String]) -> Result<Vec<Box<dyn age::Identity>>> {
    let mut identities: Vec<String> = identity_paths.to_vec();
    let mut default_identities = get_default_identity_paths()?;

    identities.append(&mut default_identities);

    if identities.is_empty() {
        Err(eyre!("No usable identity or identities"))
    } else {
        // Error out if an identity is tried to be read from stdin
        let mut stdin_guard = StdinGuard::new(true);
        Ok(age::cli_common::read_identities(
            identities,
            None,
            &mut stdin_guard,
        )?)
    }
}

/// Decrypt an age-encrypted file to a plaintext file.
///
/// The output file is created with a mode of `0o600`.
pub(crate) fn decrypt<P: AsRef<Path>>(
    input_file: P,
    output_file: P,
    identities: &[Box<dyn age::Identity>],
) -> Result<()> {
    let output_file_mode: u32 = 0o600;
    let decryptor = get_age_decryptor(input_file)?;
    decryptor
        .decrypt(identities.iter().map(|i| i.as_ref() as &dyn age::Identity))
        .map_err(Into::into)
        .and_then(|mut plaintext_reader| {
            let output = output_file
                .as_ref()
                .to_str()
                .map(std::string::ToString::to_string);
            let mut ciphertext_writer =
                OutputWriter::new(output, true, OutputFormat::Unknown, output_file_mode, false)?;
            io::copy(&mut plaintext_reader, &mut ciphertext_writer)?;
            Ok(())
        })
}

/// Encrypt a plaintext file to an age-encrypted file.
///
/// The output file is created with a mode of `0o644`.
pub(crate) fn encrypt<P: AsRef<Path>>(
    input_file: P,
    output_file: P,
    public_keys: &[String],
) -> Result<()> {
    let output_file_mode: u32 = 0o644;
    let mut input = InputReader::new(input_file.as_ref().to_str().map(str::to_string))?;

    // Create an output to the user-requested location.
    let output = OutputWriter::new(
        output_file.as_ref().to_str().map(str::to_string),
        true,
        OutputFormat::Text,
        output_file_mode,
        false,
    )?;

    let recipients = parse_recipients(public_keys)?;
    let encryptor = age::Encryptor::with_recipients(
        recipients.iter().map(|r| r.as_ref() as &dyn age::Recipient),
    )?;

    let mut output = encryptor.wrap_output(
        ArmoredWriter::wrap_output(output, Format::AsciiArmor)
            .wrap_err("Failed to wrap output with age::ArmoredWriter")?,
    )?;

    io::copy(&mut input, &mut output)?;
    output.finish().and_then(ArmoredWriter::finish)?;

    Ok(())
}

/// Re-encrypt a file in memory using the given public keys.
///
/// Decrypts the file and stream-encrypts the contents into a temporary
/// file. Afterward, the temporary file replaces the file at the input path.
///
/// Plaintext is never written to persistent storage but only processed in memory.
pub(crate) fn rekey<P: AsRef<Path>>(
    file: P,
    identities: &[Box<dyn age::Identity>],
    public_keys: &[String],
) -> Result<()> {
    let recipients = parse_recipients(public_keys)?;
    let decryptor = get_age_decryptor(&file)?;
    decryptor
        .decrypt(identities.iter().map(|i| i.as_ref() as &dyn age::Identity))
        .map_err(Into::into)
        .and_then(|mut plaintext_reader| {
            // Create a temporary file to write the re-encrypted data to
            let outfile = NamedTempFile::new()?;

            // Create an encryptor for the (new) recipients to encrypt the file for
            let encryptor = age::Encryptor::with_recipients(
                recipients.iter().map(|r| r.as_ref() as &dyn age::Recipient),
            )?;
            let mut ciphertext_writer = encryptor.wrap_output(
                ArmoredWriter::wrap_output(&outfile, Format::AsciiArmor)
                    .wrap_err("Failed to wrap output with age::ArmoredWriter")?,
            )?;

            // Do the re-encryption
            io::copy(&mut plaintext_reader, &mut ciphertext_writer)?;
            ciphertext_writer.finish().and_then(ArmoredWriter::finish)?;

            // Re-encrpytion is done, now replace the original file
            fs::copy(outfile, file)?;

            Ok(())
        })
}

#[cfg(test)]
mod test_get_age_decryptor {
    use super::*;
    use age::secrecy::SecretString;

    #[test]
    fn rejects_passphrase() -> Result<()> {
        let file = NamedTempFile::new()?;
        age::Encryptor::with_user_passphrase(SecretString::from("wurzelpfropf"))
            .wrap_output(&file)?
            .finish()?;

        let err = get_age_decryptor(file.path()).map(drop).unwrap_err();
        assert_eq!(err.to_string(), "Agenix does not support passphrases");
        Ok(())
    }
}
