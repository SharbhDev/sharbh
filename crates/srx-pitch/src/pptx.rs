//! Deterministic pure-Rust `16:9` OOXML `.pptx` generator with Two-Zone Anatomy and `<p:cNvPr descr>` alt text.

use crate::deck::{LoadedPitch, PitchSlide, format_epistemic_label};
use crate::error::PitchError;
use crate::svg_render::render_svg_to_png;
use crate::zip::DeterministicZip;
use std::fmt::Write as _;

const SLIDE_W: i64 = 12_192_000; // 13.333 in * 914400 EMU
const SLIDE_H: i64 = 6_858_000; // 7.5 in * 914400 EMU
const FIXED_TIMESTAMP: &str = "2026-12-23T00:00:00Z";

pub fn build_pptx(loaded: &LoadedPitch) -> Result<Vec<u8>, PitchError> {
    let count = loaded.deck.slides.len();
    if count == 0 {
        return Err(PitchError::InvalidSpec(
            "cannot build PPTX from empty slide deck".to_owned(),
        ));
    }
    let mut zip = DeterministicZip::new();

    zip.add_deflated("[Content_Types].xml", content_types_xml(count).into_bytes());
    zip.add_deflated("_rels/.rels", root_rels_xml().into_bytes());
    zip.add_deflated("docProps/core.xml", core_props_xml().into_bytes());
    zip.add_deflated("docProps/app.xml", app_props_xml(count).into_bytes());
    zip.add_deflated("ppt/presentation.xml", presentation_xml(count).into_bytes());
    zip.add_deflated(
        "ppt/_rels/presentation.xml.rels",
        presentation_rels_xml(count).into_bytes(),
    );
    zip.add_deflated(
        "ppt/slideMasters/slideMaster1.xml",
        SLIDE_MASTER_XML.as_bytes().to_vec(),
    );
    zip.add_deflated(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        SLIDE_MASTER_RELS_XML.as_bytes().to_vec(),
    );
    zip.add_deflated(
        "ppt/slideLayouts/slideLayout1.xml",
        SLIDE_LAYOUT_XML.as_bytes().to_vec(),
    );
    zip.add_deflated(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        SLIDE_LAYOUT_RELS_XML.as_bytes().to_vec(),
    );
    zip.add_deflated("ppt/theme/theme1.xml", THEME_XML.as_bytes().to_vec());

    for (idx, slide) in loaded.deck.slides.iter().enumerate() {
        let num = idx + 1;
        let png = render_svg_to_png(&slide.svg_content)?;
        let media_png = format!("ppt/media/slide-{num:02}.png");
        let media_svg = format!("ppt/media/slide-{num:02}.svg");
        zip.add_stored(media_png, png);
        zip.add_deflated(media_svg, slide.svg_content.as_bytes().to_vec());

        let slide_xml = render_slide_xml(loaded, slide, num, count);
        zip.add_deflated(format!("ppt/slides/slide{num}.xml"), slide_xml.into_bytes());
        zip.add_deflated(
            format!("ppt/slides/_rels/slide{num}.xml.rels"),
            slide_rels_xml(num).into_bytes(),
        );

        let narration = loaded
            .script_for(&slide.id)
            .map(|s| s.narration.as_str())
            .unwrap_or("");
        let notes_xml = render_notes_xml(slide, narration, num);
        zip.add_deflated(
            format!("ppt/notesSlides/notesSlide{num}.xml"),
            notes_xml.into_bytes(),
        );
        zip.add_deflated(
            format!("ppt/notesSlides/_rels/notesSlide{num}.xml.rels"),
            notes_rels_xml(num).into_bytes(),
        );
    }

    zip.finish()
}

fn content_types_xml(count: usize) -> String {
    let mut s = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Default Extension="svg" ContentType="image/svg+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>
  <Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>
  <Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>
"#,
    );
    for i in 1..=count {
        let _ = writeln!(
            s,
            r#"  <Override PartName="/ppt/slides/slide{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>"#
        );
        let _ = writeln!(
            s,
            r#"  <Override PartName="/ppt/notesSlides/notesSlide{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>"#
        );
    }
    s.push_str("</Types>\n");
    s
}

fn root_rels_xml() -> String {
    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>
"#
    .to_owned()
}

fn core_props_xml() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <dc:title>Sharbh Trinity Informational Thesis Deck</dc:title>
  <dc:creator>Sarvex Jatasra</dc:creator>
  <dc:description>Informational thesis only; not an offer or solicitation to sell securities.</dc:description>
  <dcterms:created xsi:type="dcterms:W3CDTF">{FIXED_TIMESTAMP}</dcterms:created>
  <dcterms:modified xsi:type="dcterms:W3CDTF">{FIXED_TIMESTAMP}</dcterms:modified>
</cp:coreProperties>
"#
    )
}

fn app_props_xml(count: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>srx-pitch</Application>
  <Slides>{count}</Slides>
  <PresentationFormat>Widescreen</PresentationFormat>
</Properties>
"#
    )
}

fn presentation_xml(count: usize) -> String {
    let mut s = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:sldMasterIdLst>
    <p:sldMasterId id="2147483648" r:id="rId1"/>
  </p:sldMasterIdLst>
  <p:sldIdLst>
"#,
    );
    for i in 1..=count {
        let sld_id = 255 + i;
        let rid = i + 2;
        let _ = writeln!(s, r#"    <p:sldId id="{sld_id}" r:id="rId{rid}"/>"#);
    }
    let _ = writeln!(s, "  </p:sldIdLst>");
    let _ = writeln!(
        s,
        r#"  <p:sldSz cx="{SLIDE_W}" cy="{SLIDE_H}" type="screen16x9"/>"#
    );
    let _ = writeln!(s, r#"  <p:notesSz cx="6858000" cy="9144000"/>"#);
    s.push_str("</p:presentation>\n");
    s
}

fn presentation_rels_xml(count: usize) -> String {
    let mut s = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>
"#,
    );
    for i in 1..=count {
        let rid = i + 2;
        let _ = writeln!(
            s,
            r#"  <Relationship Id="rId{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide{i}.xml"/>"#
        );
    }
    s.push_str("</Relationships>\n");
    s
}

fn slide_rels_xml(num: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/slide-{num:02}.png"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/slide-{num:02}.svg"/>
  <Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide{num}.xml"/>
</Relationships>
"#
    )
}

fn notes_rels_xml(num: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="../slides/slide{num}.xml"/>
</Relationships>
"#
    )
}

fn render_slide_xml(loaded: &LoadedPitch, slide: &PitchSlide, num: usize, total: usize) -> String {
    let tier_label = format_epistemic_label(&slide.epistemic_tier);
    let tier_hex = match slide.epistemic_tier.as_str() {
        "shipped_001" => "4ADE80",
        "target_budget" => "F59E0B",
        "target_model_pre_revenue" => "EA580C",
        "product_concept" => "38BDF8",
        _ => "CBD5E1",
    };

    let mut bullets_xml = String::new();
    for b in &slide.bullets {
        let _ = write!(
            bullets_xml,
            r#"<a:p><a:pPr marL="200000" indent="-120000"><a:buChar char="•"/></a:pPr><a:r><a:rPr lang="en-US" sz="1300"><a:solidFill><a:srgbClr val="F8FAFC"/></a:solidFill></a:rPr><a:t>{}</a:t></a:r></a:p>"#,
            xml_escape(b)
        );
    }

    let mut facts_xml = String::new();
    for key in &slide.telemetry_refs {
        let (lbl, val) = loaded.resolve_fact(key);
        let _ = write!(
            facts_xml,
            r#"<a:p><a:pPr spcBef="8000"/><a:r><a:rPr lang="en-US" sz="900" b="1"><a:solidFill><a:srgbClr val="94A3B8"/></a:solidFill></a:rPr><a:t>{}</a:t></a:r></a:p><a:p><a:r><a:rPr lang="en-US" sz="1300" b="1"><a:solidFill><a:srgbClr val="F8FAFC"/></a:solidFill><a:latin typeface="Courier New"/></a:rPr><a:t>{}</a:t></a:r></a:p>"#,
            xml_escape(&lbl.to_ascii_uppercase()),
            xml_escape(&val),
        );
    }

    let meta = format!(
        "SLIDE {num:02} / {total:02} · SHARBH TRINITY · VERSION {}",
        loaded.facts.version
    );
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:bg>
      <p:bgPr>
        <a:solidFill><a:srgbClr val="0D1117"/></a:solidFill>
        <a:effectLst/>
      </p:bgPr>
    </p:bg>
    <p:spTree>
      <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>
      <p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="HeroPanel"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="240000" y="220000"/><a:ext cx="9720000" cy="6060000"/></a:xfrm>
          <a:prstGeom prst="roundRect"><a:avLst/></a:prstGeom>
          <a:solidFill><a:srgbClr val="161D29"/></a:solidFill>
          <a:ln w="12700"><a:solidFill><a:srgbClr val="334155"/></a:solidFill></a:ln>
        </p:spPr>
      </p:sp>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="3" name="ProvenanceRail"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="10120000" y="220000"/><a:ext cx="1832000" cy="6060000"/></a:xfrm>
          <a:prstGeom prst="roundRect"><a:avLst/></a:prstGeom>
          <a:solidFill><a:srgbClr val="070A0F"/></a:solidFill>
          <a:ln w="12700"><a:solidFill><a:srgbClr val="64748B"/></a:solidFill></a:ln>
        </p:spPr>
      </p:sp>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="4" name="Header"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="480000" y="380000"/><a:ext cx="9240000" cy="1120000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>
        <p:txBody>
          <a:bodyPr wrap="square"/>
          <a:lstStyle/>
          <a:p><a:r><a:rPr lang="en-US" sz="1000" b="1"><a:solidFill><a:srgbClr val="EA580C"/></a:solidFill></a:rPr><a:t>{meta}</a:t></a:r></a:p>
          <a:p><a:r><a:rPr lang="en-US" sz="2400" b="1"><a:solidFill><a:srgbClr val="F8FAFC"/></a:solidFill></a:rPr><a:t>{title}</a:t></a:r></a:p>
          <a:p><a:r><a:rPr lang="en-US" sz="1300"><a:solidFill><a:srgbClr val="CBD5E1"/></a:solidFill></a:rPr><a:t>{lead}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
      <p:pic>
        <p:nvPicPr>
          <p:cNvPr id="5" name="Slide{num:02}Diagram" descr="{alt}"/>
          <p:cNvPicPr><a:picLocks noChangeAspect="1"/></p:cNvPicPr>
          <p:nvPr/>
        </p:nvPicPr>
        <p:blipFill>
          <a:blip r:embed="rId2">
            <a:extLst>
              <a:ext uri="{{96DAC541-7B7A-43D3-8B79-37D633B846F1}}">
                <asvg:svgBlip xmlns:asvg="http://schemas.microsoft.com/office/drawing/2016/SVG/main" r:embed="rId3"/>
              </a:ext>
            </a:extLst>
          </a:blip>
          <a:stretch><a:fillRect/></a:stretch>
        </p:blipFill>
        <p:spPr>
          <a:xfrm><a:off x="1800000" y="1520000"/><a:ext cx="6400000" cy="3600000"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
        </p:spPr>
      </p:pic>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="6" name="Bullets"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="480000" y="5240000"/><a:ext cx="9240000" cy="960000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>
        <p:txBody><a:bodyPr wrap="square"/><a:lstStyle/>{bullets_xml}</p:txBody>
      </p:sp>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="7" name="RailText"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="10280000" y="420000"/><a:ext cx="1520000" cy="5600000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>
        <p:txBody>
          <a:bodyPr wrap="square"/>
          <a:lstStyle/>
          <a:p><a:r><a:rPr lang="en-US" sz="900" b="1"><a:solidFill><a:srgbClr val="94A3B8"/></a:solidFill></a:rPr><a:t>PROVENANCE RAIL</a:t></a:r></a:p>
          <a:p><a:pPr spcBef="6000"/><a:r><a:rPr lang="en-US" sz="1100" b="1"><a:solidFill><a:srgbClr val="{tier_hex}"/></a:solidFill></a:rPr><a:t>{tier_label}</a:t></a:r></a:p>
          {facts_xml}
        </p:txBody>
      </p:sp>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="8" name="Disclaimer"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="240000" y="6380000"/><a:ext cx="11712000" cy="340000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>
        <p:txBody>
          <a:bodyPr wrap="square"/>
          <a:lstStyle/>
          <a:p><a:r><a:rPr lang="en-US" sz="850"><a:solidFill><a:srgbClr val="94A3B8"/></a:solidFill></a:rPr><a:t>{disclaimer}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
  <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>
</p:sld>
"#,
        meta = xml_escape(&meta),
        title = xml_escape(&slide.title),
        lead = xml_escape(&slide.lead),
        alt = xml_escape(&slide.hero_alt),
        tier_label = xml_escape(tier_label),
        disclaimer = xml_escape(&loaded.deck.disclaimer),
    )
}

fn render_notes_xml(slide: &PitchSlide, narration: &str, num: usize) -> String {
    let mut refs = String::new();
    for r in &slide.diligence_refs {
        if let Some(safe_href) = sanitize_diligence_href(&r.href) {
            let _ = writeln!(refs, "- {}: https://sharbh.dev{safe_href}", r.label);
        }
    }
    let body = format!("{narration}\n\nDiligence references:\n{refs}");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>
      <p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="Notes{num:02}"/><p:cNvSpPr txBox="1"/><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="457200" y="457200"/><a:ext cx="5943600" cy="8229600"/></a:xfrm></p:spPr>
        <p:txBody>
          <a:bodyPr/>
          <a:lstStyle/>
          <a:p><a:r><a:rPr lang="en-US" sz="1200"/><a:t>{}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
  <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>
</p:notes>
"#,
        xml_escape(&body)
    )
}

fn sanitize_diligence_href(href: &str) -> Option<&str> {
    let trimmed = href.trim();
    if !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_xml_forbidden_or_invisible(c))
    {
        return None;
    }
    Some(trimmed)
}

fn is_xml_forbidden_or_invisible(ch: char) -> bool {
    let code = ch as u32;
    let xml10_illegal = (code <= 0x08)
        || matches!(code, 0x0B | 0x0C | 0x7F | 0xFFFE | 0xFFFF)
        || (0x0E..=0x1F).contains(&code)
        || (0x80..=0x9F).contains(&code);
    let invisible = matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    );
    xml10_illegal || invisible
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_xml_forbidden_or_invisible(ch) {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

const SLIDE_MASTER_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>
      <p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>
    </p:spTree>
  </p:cSld>
  <p:clrMap bg1="dk1" tx1="lt1" bg2="dk2" tx2="lt2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>
  <p:sldLayoutIdLst>
    <p:sldLayoutId id="2147483649" r:id="rId1"/>
  </p:sldLayoutIdLst>
</p:sldMaster>
"#;

const SLIDE_MASTER_RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>
</Relationships>
"#;

const SLIDE_LAYOUT_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldLayout xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" type="blank" preserve="1">
  <p:cSld name="Blank">
    <p:spTree>
      <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>
      <p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>
    </p:spTree>
  </p:cSld>
  <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>
</p:sldLayout>
"#;

const SLIDE_LAYOUT_RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/>
</Relationships>
"#;

const THEME_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="Sharbh Sovereign Forge">
  <a:themeElements>
    <a:clrScheme name="Sharbh">
      <a:dk1><a:srgbClr val="0D1117"/></a:dk1>
      <a:lt1><a:srgbClr val="F8FAFC"/></a:lt1>
      <a:dk2><a:srgbClr val="161D29"/></a:dk2>
      <a:lt2><a:srgbClr val="CBD5E1"/></a:lt2>
      <a:accent1><a:srgbClr val="EA580C"/></a:accent1>
      <a:accent2><a:srgbClr val="38BDF8"/></a:accent2>
      <a:accent3><a:srgbClr val="4ADE80"/></a:accent3>
      <a:accent4><a:srgbClr val="F59E0B"/></a:accent4>
      <a:accent5><a:srgbClr val="7E8C9E"/></a:accent5>
      <a:accent6><a:srgbClr val="94A3B8"/></a:accent6>
      <a:hlink><a:srgbClr val="38BDF8"/></a:hlink>
      <a:folHlink><a:srgbClr val="CBD5E1"/></a:folHlink>
    </a:clrScheme>
    <a:fontScheme name="Sharbh">
      <a:majorFont><a:latin typeface="Helvetica Neue"/></a:majorFont>
      <a:minorFont><a:latin typeface="Helvetica Neue"/></a:minorFont>
    </a:fontScheme>
    <a:fmtScheme name="Sharbh">
      <a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:fillStyleLst>
      <a:lnStyleLst><a:ln w="9525"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln w="19050"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln w="25400"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln></a:lnStyleLst>
      <a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst>
      <a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:bgFillStyleLst>
    </a:fmtScheme>
  </a:themeElements>
</a:theme>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_strips_xml10_illegal_controls_and_invisibles() {
        let raw = "A<B>&\"'\0\x07\x0B\x1F\u{202E}\u{E0001}\n\tC";
        assert_eq!(xml_escape(raw), "A&lt;B&gt;&amp;&quot;&apos;\n\tC");
    }

    #[test]
    fn sanitize_diligence_href_blocks_userinfo_and_scheme_relative_hijacks() {
        assert_eq!(sanitize_diligence_href("/investors/"), Some("/investors/"));
        assert_eq!(sanitize_diligence_href("@evil.com/x"), None);
        assert_eq!(sanitize_diligence_href("//evil.com/x"), None);
        assert_eq!(sanitize_diligence_href("/../etc/passwd"), None);
        assert_eq!(sanitize_diligence_href("/ok\u{202E}bad"), None);
    }
}
