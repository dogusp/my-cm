//! A bounded XML reader for mRemoteNG and Remote Desktop Manager files: the document becomes a
//! small tree of owned elements, or a typed error.
//!
//! Nothing outside the document is ever reached and nothing grows without bound. A document
//! type declaration is refused outright, so no entity can be declared, expanded ("billion
//! laughs") or fetched (XXE); the only references read are XML's five predefined entities and
//! character references. Depth, element count, attributes per element and value lengths are
//! capped by [`crate::limits`]. Values hold whatever characters the file has, as data; the
//! readers check each one with the model's types. The tree's values are wiped when it is
//! dropped, since a Remote Desktop Manager file can hold passwords in clear text.

use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use zeroize::Zeroize;

use crate::error::{ImportError, XmlProblem};
use crate::limits::{MAX_VALUE_BYTES, MAX_XML_ATTRIBUTES, MAX_XML_DEPTH, MAX_XML_ELEMENTS};

/// One element: its local name (no namespace prefix), its attributes in order, its children
/// and its text (the character data directly inside it, joined).
#[derive(Debug, Default)]
pub(crate) struct Element {
    /// The local name.
    pub(crate) name: String,
    attributes: Vec<(String, String)>,
    /// The child elements, in order.
    pub(crate) children: Vec<Element>,
    text: String,
}

impl Drop for Element {
    fn drop(&mut self) {
        for (_, value) in &mut self.attributes {
            value.zeroize();
        }
        self.text.zeroize();
    }
}

impl Element {
    /// The value of the attribute named `key` exactly (with its prefix, if it has one).
    pub(crate) fn attribute(&self, key: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// The text directly inside.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }
}

/// The line, from 1, of a byte offset.
fn line_of(text: &str, offset: u64) -> usize {
    let end = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(text.len());
    text.as_bytes()
        .get(..end)
        .map_or(0, |b| b.iter().filter(|&&c| c == b'\n').count())
        + 1
}

/// Reads a whole document into its root element.
pub(crate) fn parse(text: &str) -> Result<Element, ImportError> {
    let mut reader = Reader::from_str(text);
    let config = reader.config_mut();
    config.check_end_names = true;
    config.expand_empty_elements = false;
    config.trim_text(false);
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let mut elements = 0usize;
    loop {
        let position = reader.buffer_position();
        let fail = |problem| ImportError::Xml {
            line: line_of(text, position),
            problem,
        };
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(e) => {
                let problem = match e {
                    quick_xml::Error::Escape(_) => XmlProblem::UnknownEntity,
                    _ => XmlProblem::NotWellFormed,
                };
                return Err(ImportError::Xml {
                    line: line_of(text, reader.error_position()),
                    problem,
                });
            }
        };
        match event {
            Event::DocType(_) => return Err(fail(XmlProblem::DocumentType)),
            Event::Start(start) => {
                let element = open(&start, &stack, root.is_some(), &mut elements).map_err(fail)?;
                stack.push(element);
            }
            Event::Empty(start) => {
                let element = open(&start, &stack, root.is_some(), &mut elements).map_err(fail)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(element),
                    None => root = Some(element),
                }
            }
            Event::End(_) => {
                let done = stack.pop().ok_or_else(|| fail(XmlProblem::NotWellFormed))?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(done),
                    None => root = Some(done),
                }
            }
            Event::Text(t) => push_text(&mut stack, &t.xml10_content()).map_err(fail)?,
            Event::CData(c) => push_text(&mut stack, &c.xml10_content()).map_err(fail)?,
            Event::GeneralRef(r) => {
                let resolved = match r.resolve_char_ref() {
                    Ok(Some(c)) => c,
                    Ok(None) => predefined(&r).ok_or_else(|| fail(XmlProblem::UnknownEntity))?,
                    Err(_) => return Err(fail(XmlProblem::BadCharacterReference)),
                };
                let mut buffer = [0u8; 4];
                push_text(&mut stack, resolved.encode_utf8(&mut buffer)).map_err(fail)?;
            }
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(ImportError::Xml {
            line: line_of(text, reader.buffer_position()),
            problem: XmlProblem::NotWellFormed,
        });
    }
    root.ok_or(ImportError::Xml {
        line: 1,
        problem: XmlProblem::NoRoot,
    })
}

/// A new element, within the bounds: depth, count, one root.
fn open(
    start: &BytesStart<'_>,
    stack: &[Element],
    has_root: bool,
    elements: &mut usize,
) -> Result<Element, XmlProblem> {
    *elements += 1;
    if *elements > MAX_XML_ELEMENTS {
        return Err(XmlProblem::TooLarge);
    }
    if stack.len() >= MAX_XML_DEPTH {
        return Err(XmlProblem::TooDeep);
    }
    if stack.is_empty() && has_root {
        return Err(XmlProblem::NotWellFormed);
    }
    let mut element = Element {
        name: String::from(start.local_name().as_ref()),
        attributes: Vec::new(),
        children: Vec::new(),
        text: String::new(),
    };
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|_| XmlProblem::NotWellFormed)?;
        if element.attributes.len() >= MAX_XML_ATTRIBUTES {
            return Err(XmlProblem::TooLarge);
        }
        let key: &str = attribute.key.as_ref();
        if key.len() > MAX_VALUE_BYTES {
            return Err(XmlProblem::TooLarge);
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|e| match e {
                quick_xml::Error::Escape(_) => XmlProblem::UnknownEntity,
                _ => XmlProblem::NotWellFormed,
            })?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(XmlProblem::TooLarge);
        }
        element
            .attributes
            .push((key.to_owned(), value.into_owned()));
    }
    Ok(element)
}

/// Adds character data to the open element; outside the root only white space may stand.
fn push_text(stack: &mut [Element], text: &str) -> Result<(), XmlProblem> {
    match stack.last_mut() {
        Some(element) => {
            if element.text.len() + text.len() > MAX_VALUE_BYTES {
                return Err(XmlProblem::TooLarge);
            }
            element.text.push_str(text);
            Ok(())
        }
        None if text.trim().is_empty() => Ok(()),
        None => Err(XmlProblem::NotWellFormed),
    }
}

/// XML's five predefined entities.
fn predefined(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn problem(text: &str) -> XmlProblem {
        match parse(text) {
            Err(ImportError::Xml { problem, .. }) => problem,
            other => panic!("expected an XML error, got {other:?}"),
        }
    }

    #[test]
    fn a_document_becomes_a_tree() {
        let root = parse(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!-- c -->\n\
             <a:Root xmlns:a=\"urn:x\" Name=\"x &amp; y &#x41;\">\
             <Child>one &lt;two&gt; &#65;<![CDATA[<raw>]]></Child><Empty k='v'/></a:Root>",
        )
        .unwrap();
        assert_eq!(root.name, "Root");
        assert_eq!(root.attribute("Name"), Some("x & y A"));
        assert_eq!(root.attribute("xmlns:a"), Some("urn:x"));
        assert_eq!(root.children[0].name, "Child");
        assert_eq!(root.children[0].text(), "one <two> A<raw>");
        assert_eq!(root.children[1].attribute("k"), Some("v"));
    }

    #[test]
    fn document_types_and_entities_are_refused() {
        let laughs = "<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\">\
                      <!ENTITY lol2 \"&lol;&lol;&lol;\">]><lolz>&lol2;</lolz>";
        assert_eq!(problem(laughs), XmlProblem::DocumentType);
        let xxe = "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>";
        assert_eq!(problem(xxe), XmlProblem::DocumentType);
        assert_eq!(problem("<x>&e;</x>"), XmlProblem::UnknownEntity);
        assert_eq!(problem("<x a=\"&e;\"/>"), XmlProblem::UnknownEntity);
        assert_eq!(problem("<x>&#0;</x>"), XmlProblem::BadCharacterReference);
    }

    #[test]
    fn malformed_documents_are_refused() {
        assert_eq!(problem("<a><b></a>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("<a>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("<a/><b/>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("text<a/>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("<a x='1' x='2'/>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("  "), XmlProblem::NoRoot);
    }

    #[test]
    fn bounds_hold() {
        let deep = "<a>".repeat(MAX_XML_DEPTH + 1) + &"</a>".repeat(MAX_XML_DEPTH + 1);
        assert_eq!(problem(&deep), XmlProblem::TooDeep);
        let fine = "<a>".repeat(MAX_XML_DEPTH) + &"</a>".repeat(MAX_XML_DEPTH);
        assert!(parse(&fine).is_ok());
        let long = format!("<a x=\"{}\"/>", "x".repeat(MAX_VALUE_BYTES + 1));
        assert_eq!(problem(&long), XmlProblem::TooLarge);
        let text = format!("<a>{}</a>", "&amp;".repeat(MAX_VALUE_BYTES + 1));
        assert_eq!(problem(&text), XmlProblem::TooLarge);
        let many: String = (0..=MAX_XML_ATTRIBUTES)
            .map(|i| format!(" a{i}=\"\""))
            .collect();
        assert_eq!(problem(&format!("<a{many}/>")), XmlProblem::TooLarge);
    }

    #[test]
    fn control_and_direction_characters_stay_data() {
        let root = parse("<a v=\"x&#x1b;[2J\u{202e}y\">&#x7;</a>").unwrap();
        assert_eq!(root.attribute("v"), Some("x\u{1b}[2J\u{202e}y"));
        assert_eq!(root.text(), "\u{7}");
    }

    #[test]
    fn errors_name_the_line() {
        assert_eq!(
            parse("<a>\n<b>\n</a>").unwrap_err(),
            ImportError::Xml {
                line: 3,
                problem: XmlProblem::NotWellFormed
            }
        );
    }

    proptest! {
        #[test]
        fn any_text_is_read_or_refused(text in "[<>/a-c=\"' &;#x0-9!\\[\\]-]{0,80}") {
            let _ = parse(&text);
        }
    }
}
