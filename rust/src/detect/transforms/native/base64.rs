use crate::base64_codec::{decode, SCBase64Mode};
include!("../base64_options.rs");

impl DetectTransformFromBase64Data {
    pub(crate) fn transform(&self, data: &[u8]) -> Option<Vec<u8>> {
        let mut input = data.get(self.offset as usize..)?;
        if self.nbytes as usize >= input.len() { return None }
        if self.nbytes != 0 { input = &input[..self.nbytes as usize]; }
        decode_buffer(input, self.mode)
    }
}

pub(crate) fn decode_buffer(input: &[u8], mode: SCBase64Mode) -> Option<Vec<u8>> {
    let mut output = vec![0; input.len()];
    let len = decode(input, &mut output, mode);
    output.truncate(len as usize);
    (len > 0).then_some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_base64_sample(sig: &str, buf: &[u8], out: &[u8]) {
        let (_, ctx) = parse_transform_base64(sig).unwrap();
        let decoded = ctx.transform(buf);
        assert_eq!(decoded.as_deref().unwrap_or(buf), out);
    }

    include!("../base64_tests.rs");
}
