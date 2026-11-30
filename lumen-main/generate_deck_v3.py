import os
import sys
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE

def create_deck(output_path: str):
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    # Theme Colors
    BG_DARK = RGBColor(11, 17, 32)         # #0B1120 Deep Tech Navy
    CARD_BG = RGBColor(19, 29, 51)         # #131D33 Dark Slate Card Fill
    CARD_BORDER = RGBColor(45, 62, 94)     # #2D3E5E Outer Border
    CARD_INNER = RGBColor(26, 39, 68)      # #1A2744 Inner Highlight Fill
    
    CYAN_ACCENT = RGBColor(14, 165, 233)   # #0EA5E9 Primary Tech Blue
    CYAN_LIGHT = RGBColor(56, 189, 248)    # #38BDF8 Highlight Cyan
    GREEN_ACCENT = RGBColor(16, 185, 129)  # #10B981 Emerald
    GREEN_LIGHT = RGBColor(52, 211, 153)   # #34D399
    AMBER_ACCENT = RGBColor(245, 158, 11)  # #F59E0B Warning/Challenge
    AMBER_LIGHT = RGBColor(251, 191, 36)   # #FBBF24
    PURPLE_ACCENT = RGBColor(129, 140, 248)# #818CF8
    
    TEXT_WHITE = RGBColor(248, 250, 252)   # #F8FAFC
    TEXT_SLATE = RGBColor(203, 213, 225)   # #CBD5E1
    TEXT_MUTED = RGBColor(148, 163, 184)   # #94A3B8
    
    FONT_HEADING = "Segoe UI"
    FONT_BODY = "Segoe UI"
    FONT_CODE = "Consolas"

    def set_slide_background(slide):
        bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(7.5))
        bg.fill.solid()
        bg.fill.fore_color.rgb = BG_DARK
        bg.line.fill.background()
        return bg

    # =========================================================================
    # SLIDE 1: SLEEK EXECUTIVE OPENING / TITLE SLIDE
    # =========================================================================
    slide1 = prs.slides.add_slide(blank_layout)
    set_slide_background(slide1)

    # Decorative subtle accent line top
    top_line = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.06))
    top_line.fill.solid()
    top_line.fill.fore_color.rgb = CYAN_ACCENT
    top_line.line.fill.background()

    # Center Hero Card / Container
    hero_w = Inches(11.733)
    hero_h = Inches(5.8)
    hero_left = Inches(0.8)
    hero_top = Inches(0.85)

    hero_box = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, hero_left, hero_top, hero_w, hero_h)
    hero_box.fill.solid()
    hero_box.fill.fore_color.rgb = CARD_BG
    hero_box.line.color.rgb = CARD_BORDER
    hero_box.line.width = Pt(1.5)

    # Inner Glow / Accent line inside Hero Card
    hero_inner_bar = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, hero_left, hero_top, hero_w, Inches(0.08))
    hero_inner_bar.fill.solid()
    hero_inner_bar.fill.fore_color.rgb = CYAN_ACCENT
    hero_inner_bar.line.fill.background()

    # Kicker Badge
    kicker_pill = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(1.3), Inches(1.4), Inches(3.2), Inches(0.38))
    kicker_pill.fill.solid()
    kicker_pill.fill.fore_color.rgb = CARD_INNER
    kicker_pill.line.color.rgb = CYAN_ACCENT
    kicker_pill.line.width = Pt(1)
    tf_kp = kicker_pill.text_frame
    p_kp = tf_kp.paragraphs[0]
    p_kp.alignment = PP_ALIGN.CENTER
    p_kp.text = "EXECUTIVE BRIEFING & LIVE DEMO"
    p_kp.font.name = FONT_HEADING
    p_kp.font.size = Pt(9.5)
    p_kp.font.bold = True
    p_kp.font.color.rgb = CYAN_LIGHT

    # Main Brand Name
    brand_box = slide1.shapes.add_textbox(Inches(1.25), Inches(1.95), Inches(10.5), Inches(1.2))
    tf_br = brand_box.text_frame
    tf_br.word_wrap = True
    tf_br.margin_left = tf_br.margin_right = tf_br.margin_top = tf_br.margin_bottom = 0
    p_br = tf_br.paragraphs[0]
    p_br.text = "LUMEN"
    p_br.font.name = FONT_HEADING
    p_br.font.size = Pt(56)
    p_br.font.bold = True
    p_br.font.color.rgb = TEXT_WHITE

    # Title / Tagline
    tagline_box = slide1.shapes.add_textbox(Inches(1.3), Inches(3.15), Inches(10.5), Inches(0.6))
    tf_tag = tagline_box.text_frame
    tf_tag.word_wrap = True
    tf_tag.margin_left = tf_tag.margin_right = tf_tag.margin_top = tf_tag.margin_bottom = 0
    p_tag = tf_tag.paragraphs[0]
    p_tag.text = "Autonomous Detection Engineering & SOC Playbook Synthesis"
    p_tag.font.name = FONT_HEADING
    p_tag.font.size = Pt(22)
    p_tag.font.bold = True
    p_tag.font.color.rgb = CYAN_LIGHT

    # Sub-description
    desc_box = slide1.shapes.add_textbox(Inches(1.3), Inches(3.8), Inches(10.5), Inches(0.7))
    tf_d = desc_box.text_frame
    tf_d.word_wrap = True
    tf_d.margin_left = tf_d.margin_right = tf_d.margin_top = tf_d.margin_bottom = 0
    p_d = tf_d.paragraphs[0]
    p_d.text = "Transforming raw Splunk telemetry and local configs into validated, production-grade detections in minutes — within a strictly air-gapped, zero-exfiltration environment."
    p_d.font.name = FONT_BODY
    p_d.font.size = Pt(13)
    p_d.font.color.rgb = TEXT_SLATE

    # Horizontal Divider inside Hero
    div_hero = slide1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(1.3), Inches(4.7), Inches(10.733), Inches(0.01))
    div_hero.fill.solid()
    div_hero.fill.fore_color.rgb = CARD_BORDER
    div_hero.line.fill.background()

    # 3 Metadata Badges along bottom of Title Slide
    pills = [
        ("PLATFORM", "Splunk Enterprise & Cloud", CYAN_ACCENT),
        ("SECURITY", "Air-Gapped LM AI Agent", AMBER_ACCENT),
        ("SESSION FORMAT", "10-Min Brief & Hands-On Demo", GREEN_ACCENT),
    ]

    pill_w = Inches(3.35)
    pill_gap = Inches(0.34)
    for idx, (label, val, col) in enumerate(pills):
        pl_left = Inches(1.3) + idx * (pill_w + pill_gap)
        p_box = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, pl_left, Inches(4.95), pill_w, Inches(1.0))
        p_box.fill.solid()
        p_box.fill.fore_color.rgb = CARD_INNER
        p_box.line.color.rgb = col
        p_box.line.width = Pt(1)
        tf_pb = p_box.text_frame
        tf_pb.word_wrap = True
        tf_pb.margin_left = tf_pb.margin_right = Inches(0.15)
        tf_pb.margin_top = Inches(0.12)
        tf_pb.margin_bottom = Inches(0.08)
        p1 = tf_pb.paragraphs[0]
        p1.text = label
        p1.font.name = FONT_HEADING
        p1.font.size = Pt(8.5)
        p1.font.bold = True
        p1.font.color.rgb = col
        p2 = tf_pb.add_paragraph()
        p2.text = val
        p2.font.name = FONT_HEADING
        p2.font.size = Pt(11)
        p2.font.bold = True
        p2.font.color.rgb = TEXT_WHITE

    # =========================================================================
    # SLIDE 2: ULTRA-CONDENSED EXECUTIVE OVERVIEW (30-60 SECOND BRIEFING)
    # =========================================================================
    slide2 = prs.slides.add_slide(blank_layout)
    set_slide_background(slide2)

    # Top Right Badge
    s2_badge = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(10.7), Inches(0.42), Inches(1.833), Inches(0.36))
    s2_badge.fill.solid()
    s2_badge.fill.fore_color.rgb = CARD_INNER
    s2_badge.line.color.rgb = CYAN_ACCENT
    s2_badge.line.width = Pt(1)
    tf_s2b = s2_badge.text_frame
    p_s2b = tf_s2b.paragraphs[0]
    p_s2b.alignment = PP_ALIGN.CENTER
    p_s2b.text = "EXECUTIVE OVERVIEW"
    p_s2b.font.name = FONT_HEADING
    p_s2b.font.size = Pt(9.5)
    p_s2b.font.bold = True
    p_s2b.font.color.rgb = CYAN_LIGHT

    # Kicker
    kicker_box2 = slide2.shapes.add_textbox(Inches(0.8), Inches(0.40), Inches(9.5), Inches(0.3))
    tf_k2 = kicker_box2.text_frame
    tf_k2.word_wrap = True
    tf_k2.margin_left = tf_k2.margin_right = tf_k2.margin_top = tf_k2.margin_bottom = 0
    p_k2 = tf_k2.paragraphs[0]
    p_k2.text = "LUMEN • STRATEGIC SUMMARY".upper()
    p_k2.font.name = FONT_HEADING
    p_k2.font.size = Pt(9.5)
    p_k2.font.bold = True
    p_k2.font.color.rgb = CYAN_LIGHT

    # Main Title
    title_box2 = slide2.shapes.add_textbox(Inches(0.8), Inches(0.70), Inches(9.8), Inches(0.55))
    tf_t2 = title_box2.text_frame
    tf_t2.word_wrap = True
    tf_t2.margin_left = tf_t2.margin_right = tf_t2.margin_top = tf_t2.margin_bottom = 0
    p_t2 = tf_t2.paragraphs[0]
    p_t2.text = "Executive Overview: Purpose & Impact"
    p_t2.font.name = FONT_HEADING
    p_t2.font.size = Pt(21)
    p_t2.font.bold = True
    p_t2.font.color.rgb = TEXT_WHITE

    # Subtitle
    sub_box2 = slide2.shapes.add_textbox(Inches(0.8), Inches(1.24), Inches(10.5), Inches(0.35))
    tf_s2 = sub_box2.text_frame
    tf_s2.word_wrap = True
    tf_s2.margin_left = tf_s2.margin_right = tf_s2.margin_top = tf_s2.margin_bottom = 0
    p_s2 = tf_s2.paragraphs[0]
    p_s2.text = "A high-level view of the challenge, the solution, and the measurable value before our live demo."
    p_s2.font.name = FONT_BODY
    p_s2.font.size = Pt(11)
    p_s2.font.color.rgb = TEXT_MUTED

    # Header Rule
    rule2 = slide2.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.8), Inches(1.64), Inches(11.733), Inches(0.02))
    rule2.fill.solid()
    rule2.fill.fore_color.rgb = CARD_BORDER
    rule2.line.fill.background()

    # 3 High-Impact Cards: ULTRA CONDENSED
    card_w = Inches(3.72)
    card_gap = Inches(0.28)
    card_top = Inches(1.82)
    card_h = Inches(4.35)

    # ------------------ CARD 1: THE FRICTION (Amber) ------------------
    c1_left = Inches(0.8)
    c1 = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c1_left, card_top, card_w, card_h)
    c1.fill.solid()
    c1.fill.fore_color.rgb = CARD_BG
    c1.line.color.rgb = CARD_BORDER
    c1.line.width = Pt(1)

    c1_bar = slide2.shapes.add_shape(MSO_SHAPE.RECTANGLE, c1_left, card_top, card_w, Inches(0.08))
    c1_bar.fill.solid()
    c1_bar.fill.fore_color.rgb = AMBER_ACCENT
    c1_bar.line.fill.background()

    tb_c1 = slide2.shapes.add_textbox(c1_left + Inches(0.22), card_top + Inches(0.2), card_w - Inches(0.44), card_h - Inches(0.35))
    tf_c1 = tb_c1.text_frame
    tf_c1.word_wrap = True
    tf_c1.margin_left = tf_c1.margin_right = tf_c1.margin_top = tf_c1.margin_bottom = 0

    p = tf_c1.paragraphs[0]
    p.text = "THE PROBLEM"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10)
    p.font.bold = True
    p.font.color.rgb = AMBER_LIGHT

    p = tf_c1.add_paragraph()
    p.text = "Manual, Slow & Fragmented"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(12)

    # Metric Banner inside Card 1
    m1_box = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c1_left + Inches(0.2), card_top + Inches(0.85), card_w - Inches(0.4), Inches(0.85))
    m1_box.fill.solid()
    m1_box.fill.fore_color.rgb = CARD_INNER
    m1_box.line.color.rgb = AMBER_ACCENT
    m1_box.line.width = Pt(1)
    tf_m1 = m1_box.text_frame
    tf_m1.word_wrap = True
    tf_m1.margin_left = tf_m1.margin_right = Inches(0.12)
    tf_m1.margin_top = Inches(0.08)
    tf_m1.margin_bottom = Inches(0.05)
    pm1 = tf_m1.paragraphs[0]
    pm1.text = "~3 Hours / $600"
    pm1.font.name = FONT_HEADING
    pm1.font.size = Pt(14)
    pm1.font.bold = True
    pm1.font.color.rgb = AMBER_LIGHT
    pm2 = tf_m1.add_paragraph()
    pm2.text = "Average engineering labor to build 1 alert + 1 triage playbook."
    pm2.font.name = FONT_BODY
    pm2.font.size = Pt(8.5)
    pm2.font.color.rgb = TEXT_SLATE

    # Ultra brief bullets
    tb_c1_b = slide2.shapes.add_textbox(c1_left + Inches(0.22), card_top + Inches(1.85), card_w - Inches(0.44), card_h - Inches(1.95))
    tf_c1_b = tb_c1_b.text_frame
    tf_c1_b.word_wrap = True
    tf_c1_b.margin_left = tf_c1_b.margin_right = tf_c1_b.margin_top = tf_c1_b.margin_bottom = 0

    c1_bullets = [
        ("Generic AI Hallucinates:", "Standard LLMs invent fields, sourcetypes & macros because they lack local Splunk configs."),
        ("Siloed Context:", "Inputs, props, transforms, lookups, and ICDs are scattered across disparate directories."),
        ("Air-Gap Mandates:", "Defense compliance strictly prohibits sending logs or host lists to public clouds.")
    ]
    for idx, (b_t, b_d) in enumerate(c1_bullets):
        p = tf_c1_b.paragraphs[0] if idx == 0 else tf_c1_b.add_paragraph()
        r1 = p.add_run()
        r1.text = "• " + b_t + " "
        r1.font.bold = True
        r1.font.size = Pt(9.5)
        r1.font.color.rgb = TEXT_WHITE
        r1.font.name = FONT_BODY
        r2 = p.add_run()
        r2.text = b_d
        r2.font.size = Pt(9)
        r2.font.color.rgb = TEXT_SLATE
        r2.font.name = FONT_BODY
        p.space_after = Pt(8)

    # ------------------ CARD 2: WHAT LUMEN DOES (Cyan) ------------------
    c2_left = c1_left + card_w + card_gap
    c2 = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c2_left, card_top, card_w, card_h)
    c2.fill.solid()
    c2.fill.fore_color.rgb = CARD_BG
    c2.line.color.rgb = CARD_BORDER
    c2.line.width = Pt(1)

    c2_bar = slide2.shapes.add_shape(MSO_SHAPE.RECTANGLE, c2_left, card_top, card_w, Inches(0.08))
    c2_bar.fill.solid()
    c2_bar.fill.fore_color.rgb = CYAN_ACCENT
    c2_bar.line.fill.background()

    tb_c2 = slide2.shapes.add_textbox(c2_left + Inches(0.22), card_top + Inches(0.2), card_w - Inches(0.44), card_h - Inches(0.35))
    tf_c2 = tb_c2.text_frame
    tf_c2.word_wrap = True
    tf_c2.margin_left = tf_c2.margin_right = tf_c2.margin_top = tf_c2.margin_bottom = 0

    p = tf_c2.paragraphs[0]
    p.text = "THE SOLUTION"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10)
    p.font.bold = True
    p.font.color.rgb = CYAN_LIGHT

    p = tf_c2.add_paragraph()
    p.text = "Context-Grounded AI IDE"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(12)

    # Metric Banner inside Card 2
    m2_box = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c2_left + Inches(0.2), card_top + Inches(0.85), card_w - Inches(0.4), Inches(0.85))
    m2_box.fill.solid()
    m2_box.fill.fore_color.rgb = CARD_INNER
    m2_box.line.color.rgb = CYAN_ACCENT
    m2_box.line.width = Pt(1)
    tf_m2 = m2_box.text_frame
    tf_m2.word_wrap = True
    tf_m2.margin_left = tf_m2.margin_right = Inches(0.12)
    tf_m2.margin_top = Inches(0.08)
    tf_m2.margin_bottom = Inches(0.05)
    pm1 = tf_m2.paragraphs[0]
    pm1.text = "5-Tool Offline Sandbox"
    pm1.font.name = FONT_HEADING
    pm1.font.size = Pt(14)
    pm1.font.bold = True
    pm1.font.color.rgb = CYAN_LIGHT
    pm2 = tf_m2.add_paragraph()
    pm2.text = "Strict zero-exfiltration agent harness running on local context."
    pm2.font.name = FONT_BODY
    pm2.font.size = Pt(8.5)
    pm2.font.color.rgb = TEXT_SLATE

    tb_c2_b = slide2.shapes.add_textbox(c2_left + Inches(0.22), card_top + Inches(1.85), card_w - Inches(0.44), card_h - Inches(1.95))
    tf_c2_b = tb_c2_b.text_frame
    tf_c2_b.word_wrap = True
    tf_c2_b.margin_left = tf_c2_b.margin_right = tf_c2_b.margin_top = tf_c2_b.margin_bottom = 0

    c2_bullets = [
        ("Ingests Local Splunk Files:", "Parses indexes, inputs, props/transforms extractions, macros & lookups into an in-memory graph."),
        ("Automated Gap Analysis:", "Scans active telemetry against MITRE ATT&CK; maps blind spots without duplicate rules."),
        ("Co-Pilot & Playbooks:", "Generates production SPL and automatically pairs 4-stage SOC triage playbooks.")
    ]
    for idx, (b_t, b_d) in enumerate(c2_bullets):
        p = tf_c2_b.paragraphs[0] if idx == 0 else tf_c2_b.add_paragraph()
        r1 = p.add_run()
        r1.text = "• " + b_t + " "
        r1.font.bold = True
        r1.font.size = Pt(9.5)
        r1.font.color.rgb = TEXT_WHITE
        r1.font.name = FONT_BODY
        r2 = p.add_run()
        r2.text = b_d
        r2.font.size = Pt(9)
        r2.font.color.rgb = TEXT_SLATE
        r2.font.name = FONT_BODY
        p.space_after = Pt(8)

    # ------------------ CARD 3: MEASURABLE ROI (Emerald) ------------------
    c3_left = c2_left + card_w + card_gap
    c3 = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c3_left, card_top, card_w, card_h)
    c3.fill.solid()
    c3.fill.fore_color.rgb = CARD_BG
    c3.line.color.rgb = CARD_BORDER
    c3.line.width = Pt(1)

    c3_bar = slide2.shapes.add_shape(MSO_SHAPE.RECTANGLE, c3_left, card_top, card_w, Inches(0.08))
    c3_bar.fill.solid()
    c3_bar.fill.fore_color.rgb = GREEN_ACCENT
    c3_bar.line.fill.background()

    tb_c3 = slide2.shapes.add_textbox(c3_left + Inches(0.22), card_top + Inches(0.2), card_w - Inches(0.44), card_h - Inches(0.35))
    tf_c3 = tb_c3.text_frame
    tf_c3.word_wrap = True
    tf_c3.margin_left = tf_c3.margin_right = tf_c3.margin_top = tf_c3.margin_bottom = 0

    p = tf_c3.paragraphs[0]
    p.text = "THE IMPACT"
    p.font.name = FONT_HEADING
    p.font.size = Pt(10)
    p.font.bold = True
    p.font.color.rgb = GREEN_LIGHT

    p = tf_c3.add_paragraph()
    p.text = "Measurable Value & Speed"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.space_after = Pt(12)

    # Metric Banner inside Card 3
    m3_box = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, c3_left + Inches(0.2), card_top + Inches(0.85), card_w - Inches(0.4), Inches(0.85))
    m3_box.fill.solid()
    m3_box.fill.fore_color.rgb = CARD_INNER
    m3_box.line.color.rgb = GREEN_ACCENT
    m3_box.line.width = Pt(1)
    tf_m3 = m3_box.text_frame
    tf_m3.word_wrap = True
    tf_m3.margin_left = tf_m3.margin_right = Inches(0.12)
    tf_m3.margin_top = Inches(0.08)
    tf_m3.margin_bottom = Inches(0.05)
    pm1 = tf_m3.paragraphs[0]
    pm1.text = "$600+ Net Savings / Rule"
    pm1.font.name = FONT_HEADING
    pm1.font.size = Pt(14)
    pm1.font.bold = True
    pm1.font.color.rgb = GREEN_LIGHT
    pm2 = tf_m3.add_paragraph()
    pm2.text = "$400 per alert draft + $200 per playbook, tracked live."
    pm2.font.name = FONT_BODY
    pm2.font.size = Pt(8.5)
    pm2.font.color.rgb = TEXT_SLATE

    tb_c3_b = slide2.shapes.add_textbox(c3_left + Inches(0.22), card_top + Inches(1.85), card_w - Inches(0.44), card_h - Inches(1.95))
    tf_c3_b = tb_c3_b.text_frame
    tf_c3_b.word_wrap = True
    tf_c3_b.margin_left = tf_c3_b.margin_right = tf_c3_b.margin_top = tf_c3_b.margin_bottom = 0

    c3_bullets = [
        ("Zero Hallucinations:", "100% verified against real indexes, sourcetypes, and field extraction stanzas."),
        ("1-Click Packaging:", "Exports deployable .spl/.zip archives, lookups, and silent Deploy-To-Splunk.bat."),
        ("Synthetic Simulation:", "Generates .stash_hec test events to safely test alerts before production.")
    ]
    for idx, (b_t, b_d) in enumerate(c3_bullets):
        p = tf_c3_b.paragraphs[0] if idx == 0 else tf_c3_b.add_paragraph()
        r1 = p.add_run()
        r1.text = "• " + b_t + " "
        r1.font.bold = True
        r1.font.size = Pt(9.5)
        r1.font.color.rgb = TEXT_WHITE
        r1.font.name = FONT_BODY
        r2 = p.add_run()
        r2.text = b_d
        r2.font.size = Pt(9)
        r2.font.color.rgb = TEXT_SLATE
        r2.font.name = FONT_BODY
        p.space_after = Pt(8)

    # ------------------ Bottom Demo Pipeline Bar ------------------
    pipe_box = slide2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(6.32), Inches(11.733), Inches(0.75))
    pipe_box.fill.solid()
    pipe_box.fill.fore_color.rgb = CARD_INNER
    pipe_box.line.color.rgb = CYAN_ACCENT
    pipe_box.line.width = Pt(1)

    tf_pipe = pipe_box.text_frame
    tf_pipe.word_wrap = True
    tf_pipe.margin_left = Inches(0.25)
    tf_pipe.margin_right = Inches(0.25)
    tf_pipe.margin_top = Inches(0.14)
    tf_pipe.margin_bottom = Inches(0.10)

    p_pp = tf_pipe.paragraphs[0]
    r_k = p_pp.add_run()
    r_k.text = "LIVE DEMO TRANSITION (10-MIN DEMO):  "
    r_k.font.name = FONT_HEADING
    r_k.font.bold = True
    r_k.font.size = Pt(10)
    r_k.font.color.rgb = CYAN_LIGHT

    r_flow = p_pp.add_run()
    r_flow.text = "1. Ingest Context  →  2. Run Gap Analysis  →  3. Co-Pilot Tailoring  →  4. 1-Click App Build"
    r_flow.font.name = FONT_HEADING
    r_flow.font.bold = True
    r_flow.font.size = Pt(11)
    r_flow.font.color.rgb = TEXT_WHITE

    # =========================================================================
    # SLIDE 3: BLANK SLIDE (Theme-matched dark canvas for personal notes/demo)
    # =========================================================================
    slide3 = prs.slides.add_slide(blank_layout)
    set_slide_background(slide3)

    # Save presentation
    prs.save(output_path)
    print(f"Presentation successfully updated with Opening Slide at: {output_path}")

if __name__ == "__main__":
    out_file = r"C:\Users\e490964\Downloads\Devin\lumen-main\Lumen_Tool_Overview.pptx"
    create_deck(out_file)
