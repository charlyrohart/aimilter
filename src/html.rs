//! Reads an HTML message like a mail program: which text people see, which text
//! is hidden from them, and where links lead.
//!
//! This only knows styles written in the elements themselves, so it can be
//! wrong. Hidden text is therefore kept and marked, never dropped.

use html5gum::{SpanBound, StartTag, State, Token, Tokenizer};

use crate::links::web_url;
use crate::pictures::{self, Shown};

/// Deeper elements are read as part of the last one that fits.
const MAX_DEPTH: usize = 200;
/// Side in pixels assumed for a picture from the web that does not state it.
const UNKNOWN_SIZE: f64 = 1000.0;
/// Elements without an end tag.
const VOID: &[&str] = &["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"];
/// Elements that do not separate words.
const INLINE: &[&str] = &[
    "a", "abbr", "b", "bdi", "bdo", "big", "code", "del", "em", "font", "i", "img", "ins", "label", "mark", "q", "s",
    "small", "span", "strike", "strong", "sub", "sup", "tt", "u", "wbr",
];
/// Elements that end where the next one of the same kind starts.
const IMPLIED_END: &[&str] = &["p", "li", "td", "th", "tr", "dt", "dd"];

/// A web address in the message.
#[derive(Debug, PartialEq)]
pub struct Link {
    pub url: String,
    /// There is something to click on. Links without it may only be there to
    /// distract from the others.
    pub shown: bool,
}

#[derive(Debug, Default, PartialEq)]
pub struct Page {
    pub visible: String,
    pub hidden: String,
    pub links: Vec<Link>,
    /// Address that incomplete links refer to.
    pub base: Option<String>,
    /// Square pixels of pictures loaded from the web.
    pub picture_area: f64,
    /// Pictures from inside the message.
    pub pictures: Vec<Shown>,
}

#[derive(Clone, Copy, Default)]
struct Style {
    /// Contains no text for people, such as a script.
    code: bool,
    hidden: bool,
    /// Unlike the others, this can be undone by an element inside.
    tiny: bool,
}

impl Page {
    pub fn read(html: &str) -> Self {
        Self::read_part(html, false)
    }

    /// `conditional` is true for what only Outlook displays.
    fn read_part(html: &str, conditional: bool) -> Self {
        let mut page = Self::default();
        // Elements around the current position.
        let mut open: Vec<(String, Style)> = Vec::new();
        // The link around the current position.
        let mut link = None;
        let mut tokens = Tokenizer::new(html);
        while let Some(Ok(token)) = tokens.next() {
            let style = open.last().map_or(Style::default(), |(_, style)| *style);
            match token {
                Token::StartTag(tag) => {
                    let name = String::from_utf8_lossy(&tag.name).into_owned();
                    if let Some(state) = raw_content(&name) {
                        tokens.set_state(state);
                    }
                    let inline = INLINE.contains(&name.as_str());
                    if !inline {
                        page.add("\n", style);
                    }
                    page.add_links(&name, &tag, style, &mut link);
                    if VOID.contains(&name.as_str()) {
                        continue;
                    }
                    let ends = |last: &str| (last == "p" && !inline) || (last == name && IMPLIED_END.contains(&last));
                    if open.last().is_some_and(|(last, _)| ends(last)) {
                        open.pop();
                    }
                    if open.len() < MAX_DEPTH {
                        let parent = open.last().map_or(Style::default(), |(_, style)| *style);
                        let mut style = parent.with(&name, &tag);
                        // Settings for Outlook, in nearly every newsletter.
                        style.code |= conditional && name == "xml";
                        open.push((name, style));
                    }
                }
                Token::EndTag(tag) => {
                    let name = String::from_utf8_lossy(&tag.name);
                    if name == "a" {
                        link = None;
                    }
                    if !INLINE.contains(&&*name) {
                        page.add("\n", style);
                    }
                    if let Some(at) = open.iter().rposition(|(open, _)| *open == name) {
                        open.truncate(at);
                    }
                }
                // Line breaks in the source mean nothing.
                Token::String(string) => {
                    let string = String::from_utf8_lossy(&string).replace(['\r', '\n'], " ");
                    page.add(&string, style);
                    if style.is_shown() && !string.trim().is_empty() {
                        page.show(link);
                    }
                }
                Token::Comment(comment) if !conditional => {
                    if let Some(html) = for_outlook(&String::from_utf8_lossy(&comment)) {
                        let part = Self::read_part(html, true);
                        page.hidden += &part.visible;
                        page.hidden += &part.hidden;
                        page.links.extend(part.links.into_iter().map(|link| Link { shown: false, ..link }));
                    }
                }
                _ => {}
            }
        }
        page
    }

    fn add(&mut self, string: &str, style: Style) {
        if style.hidden || style.tiny {
            self.hidden.push_str(string);
        } else if !style.code {
            self.visible.push_str(string);
        }
    }

    /// Notes that there is something to click on in this link.
    fn show(&mut self, link: Option<usize>) {
        if let Some(link) = link {
            self.links[link].shown = true;
        }
    }

    fn add_links<S: SpanBound>(&mut self, name: &str, tag: &StartTag<S>, style: Style, link: &mut Option<usize>) {
        let mut add = |url: Option<String>, shown| {
            self.links.extend(url.map(|url| Link { url, shown }));
        };
        match name {
            "a" => {
                let url = attribute(tag, "href").or_else(|| attribute(tag, "xlink:href"));
                *link = url.is_some().then_some(self.links.len());
                self.links.extend(url.map(|url| Link { url, shown: false }));
            }
            "area" => add(attribute(tag, "href"), true),
            "form" => add(attribute(tag, "action"), true),
            "button" | "input" => add(attribute(tag, "formaction"), true),
            // Opens the address by itself: content="0; url=https://..."
            "meta" if attribute(tag, "http-equiv").is_some_and(|kind| kind.eq_ignore_ascii_case("refresh")) => {
                let content = attribute(tag, "content").unwrap_or_default();
                let at = content.to_ascii_lowercase().find("url=");
                add(at.map(|at| content[at + 4..].trim_matches(['\'', '"', ' ']).to_owned()), true);
            }
            "base" if self.base.is_none() => self.base = attribute(tag, "href"),
            "img" => {
                let style = style.with(name, tag);
                if style.is_shown() {
                    self.show(*link);
                    let source = attribute(tag, "src").unwrap_or_default();
                    if pictures::is_inside(&source) {
                        self.pictures.push(Shown { source, area: picture_area(tag) });
                    } else if web_url(&source, None).is_some() {
                        self.picture_area += picture_area(tag).unwrap_or(UNKNOWN_SIZE * UNKNOWN_SIZE);
                    }
                }
            }
            _ => {}
        }
    }
}

/// How to read what is inside an element that contains no further elements.
/// Browsers do the same, so that "<!--" in a style sheet starts no comment.
/// `noscript` is missing here because mail programs run no scripts.
fn raw_content(name: &str) -> Option<State> {
    Some(match name {
        "title" | "textarea" => State::RcData,
        "style" | "xmp" | "iframe" | "noembed" | "noframes" => State::RawText,
        "script" => State::ScriptData,
        "plaintext" => State::PlainText,
        _ => return None,
    })
}

/// What Outlook for Windows displays of a comment, and others do not:
/// `<!--[if mso]> ... <![endif]-->`
fn for_outlook(comment: &str) -> Option<&str> {
    let condition = comment.trim_start().strip_prefix('[')?.trim_start();
    if !condition.get(..2)?.eq_ignore_ascii_case("if") {
        return None;
    }
    let (_, html) = condition.split_once("]>")?;
    Some(html.rfind("<![").map_or(html, |end| &html[..end]))
}

fn attribute<S: SpanBound>(tag: &StartTag<S>, name: &str) -> Option<String> {
    let found = tag.attributes.iter().find(|(key, _)| key.as_slice() == name.as_bytes());
    found.map(|(_, value)| String::from_utf8_lossy(value).into_owned())
}

/// Properties in a style attribute. As in a browser, the last one counts,
/// unless an earlier one is important.
fn properties<S: SpanBound>(tag: &StartTag<S>) -> Vec<(String, String)> {
    let mut css: String = attribute(tag, "style").unwrap_or_default().to_ascii_lowercase();
    css.retain(|c| !c.is_whitespace());
    while let Some(start) = css.find("/*") {
        let end = css[start + 2..].find("*/").map_or(css.len(), |end| start + 2 + end + 2);
        css.replace_range(start..end, "");
    }
    let mut found: Vec<(String, String, bool)> = Vec::new();
    for (name, value) in css.split(';').filter_map(|declaration| declaration.split_once(':')) {
        let (value, important) = value.strip_suffix("!important").map_or((value, false), |value| (value, true));
        match found.iter_mut().find(|(known, ..)| known == name) {
            Some((.., true)) if !important => {}
            Some(known) => (known.1, known.2) = (value.to_owned(), important),
            None => found.push((name.to_owned(), value.to_owned(), important)),
        }
    }
    found.into_iter().map(|(name, value, _)| (name, value)).collect()
}

impl Style {
    fn is_shown(self) -> bool {
        !(self.code || self.hidden || self.tiny)
    }

    /// Style of an element inside this one.
    fn with<S: SpanBound>(mut self, name: &str, tag: &StartTag<S>) -> Self {
        self.code |= matches!(name, "script" | "style" | "title" | "template");
        self.hidden |= attribute(tag, "hidden").is_some() || matches!(name, "iframe" | "noembed" | "noframes");
        for (property, value) in properties(tag) {
            match property.as_str() {
                "display" => self.hidden |= value == "none",
                "visibility" => self.hidden |= value == "hidden",
                "max-height" | "opacity" => self.hidden |= size(&value).is_some_and(|(number, _)| number == 0.0),
                "font-size" => {
                    self.tiny = size(&value)
                        .is_some_and(|(number, unit)| number == 0.0 || (number <= 2.0 && matches!(unit, "px" | "pt")));
                }
                _ => {}
            }
        }
        // Code stays code, whatever its style.
        if self.code {
            (self.hidden, self.tiny) = (false, false);
        }
        self
    }
}

/// Splits "12px" into number and unit.
fn size(value: &str) -> Option<(f64, &str)> {
    let end = value.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(value.len());
    Some((value[..end].parse().ok()?, &value[end..]))
}

/// Square pixels of a picture, if given. If only one side is, it is taken for a
/// square.
fn picture_area<S: SpanBound>(tag: &StartTag<S>) -> Option<f64> {
    let styles = properties(tag);
    let side = |name: &str| {
        let style = styles.iter().find(|(property, _)| property == name).map(|(_, value)| value.clone());
        let value = style.or_else(|| attribute(tag, name))?;
        size(value.trim()).filter(|(_, unit)| matches!(*unit, "" | "px")).map(|(number, _)| number)
    };
    let (width, height) = (side("width"), side("height"));
    let known = width.or(height)?;
    Some(width.unwrap_or(known) * height.unwrap_or(known))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(html: &str) -> (String, String) {
        let words = |text: String| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let text = Page::read(html);
        (words(text.visible), words(text.hidden))
    }

    #[test]
    fn hidden_text_is_separated() {
        for style in [
            "display:none",
            "DISPLAY : None !important",
            "color:red; visibility:hidden",
            "font-size:0",
            "font-size:1px",
            "max-height:0px;overflow:hidden",
            "opacity:0",
        ] {
            let html = format!("<div>Pay <span style='{style}'>lunch</span>now</div>");
            assert_eq!(read(&html), ("Pay now".into(), "lunch".into()), "{style}");
        }
        assert_eq!(read("<p hidden>a</p>b"), ("b".into(), "a".into()));
        for style in ["display:block", "font-size:0.9em", "font-size:12px", "opacity:0.5", "max-height:none"] {
            assert_eq!(read(&format!("<p style='{style}'>a</p>")), ("a".into(), "".into()), "{style}");
        }
        // Common in newsletters: the space around a text has no size.
        assert_eq!(read("<td style='font-size:0px'><div style='font-size:13px'>a</div></td>").0, "a");
    }

    #[test]
    fn hidden_elements_end_like_in_a_browser() {
        assert_eq!(read("<p style='display:none'>a<p>b"), ("b".into(), "a".into()));
        assert_eq!(read("<p style='display:none'>a<div>b</div>"), ("b".into(), "a".into()));
        assert_eq!(read("<table><tr><td><div hidden>a</td><td>b"), ("b".into(), "a".into()));
        assert_eq!(read("<div hidden>a<br>b<img></div>c</div>d"), ("c d".into(), "a b".into()));
    }

    #[test]
    fn words_and_lines_are_kept() {
        assert_eq!(read("V<b></b>ia<!-- x -->gra &amp; <i>more</i>").0, "Viagra & more");
        assert_eq!(read("<td>a</td><td>b</td>").0, "a b");
        assert_eq!(Page::read("a\nb<br>c").visible, "a b\nc");
        assert_eq!(read("<title>t</title><style>p { x }</style><script>if (a < b) {}</script>a"), ("a".into(), "".into()));
    }

    #[test]
    fn unfinished_comments_in_code_hide_nothing() {
        for name in ["style", "script", "title", "xmp", "iframe", "noframes", "textarea"] {
            let page = Page::read(&format!("<{name}><!-- </{name}><p>Pay now</p><a href='https://evil.net'>here</a>"));
            assert!(page.visible.contains("Pay now"), "{name}: {page:?}");
            assert_eq!(page.links, [Link { url: "https://evil.net".into(), shown: true }], "{name}");
        }
    }

    #[test]
    fn text_for_outlook_is_kept_as_hidden() {
        let page = Page::read("a<!--[if mso]><p>Pay <a href='https://evil.net'>now</a></p><![endif]-->b<!-- c -->");
        assert_eq!(page.visible, "ab");
        assert_eq!(page.hidden.split_whitespace().collect::<Vec<_>>(), ["Pay", "now"]);
        assert_eq!(page.links, [Link { url: "https://evil.net".into(), shown: false }]);
        // Meant for all others, and settings without any text.
        assert_eq!(read("<!--[if !mso]><!--><p>a</p><!--<![endif]-->"), ("a".into(), "".into()));
        assert_eq!(read("<!--[if mso]><xml><o:Dpi>96</o:Dpi></xml><![endif]-->a"), ("a".into(), "".into()));
        let nested = "<!--[if a]>".repeat(100_000);
        assert_eq!(read(&nested).0, "");
    }

    #[test]
    fn the_last_style_counts() {
        assert_eq!(read("<p style='display:none;display:block'>a</p>").0, "a");
        assert_eq!(read("<p style='display:none!important;display:block'>a</p>").1, "a");
        assert_eq!(read("<p style='display:/* x */none'>a</p>").1, "a");
    }

    #[test]
    fn links_show_whether_they_can_be_clicked() {
        let shown = |html: &str| Page::read(html).links.iter().map(|link| link.shown).collect::<Vec<_>>();
        assert_eq!(shown("<a href=1></a><a href=2> </a><a href=3><b>x</b></a>y<a href=4><img></a>"), [false, false, true, true]);
        assert_eq!(shown("<a href=1 style='display:none'>x</a><a href=2><i hidden>x</i></a>"), [false, false]);
        assert_eq!(shown("<form action=1><button formaction=2>x</button><meta http-equiv=Refresh content='0; URL=3'>"), [true; 3]);
    }

    #[test]
    fn pictures_are_measured() {
        let area = |attributes: &str| Page::read(&format!("<img src='https://a.net/1' {attributes}>")).picture_area;
        assert_eq!(area("width=1 height=1"), 1.0);
        assert_eq!(area("width='150' style='width:200px; height:50px'"), 10_000.0);
        assert_eq!(area("height=60"), 3600.0);
        assert_eq!(area("width='100%'"), 1_000_000.0);
        assert_eq!(area("style='display:none'"), 0.0);
        let inside = |html: &str| Page::read(html).pictures.into_iter().map(|shown| (shown.source, shown.area)).collect::<Vec<_>>();
        assert_eq!(inside("<img src='cid:a'><img width=20 src='data:,x'>"), [("cid:a".into(), None), ("data:,x".into(), Some(400.0))]);
        assert_eq!(inside("<img src='cid:a' style='display:none'><div hidden><img src='cid:b'></div><img><img src='https://a.net/1'>"), []);
        assert_eq!(Page::read("<img src='cid:photo'>").picture_area, 0.0);
    }

    #[test]
    fn deep_nesting_is_harmless() {
        let html = format!("{}a{}b", "<div>".repeat(100_000), "</div>".repeat(100_000));
        assert_eq!(read(&html).0, "a b");
    }
}
