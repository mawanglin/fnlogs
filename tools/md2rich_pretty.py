#!/usr/bin/env python3
"""把论坛发帖 Markdown 转成「漂亮版 + 一键复制富文本」的本地 HTML 页面。

用法: python tools/md2rich_pretty.py 输入.md 输出.html
- 正文每个元素都带内联样式（复制到论坛富文本编辑器后格式不丢）
- 页面顶部固定工具条：一键复制全文（富文本）/ 复制 Markdown 源码
"""
import re
import sys
import html
import pathlib

SRC = pathlib.Path(sys.argv[1])
DST = pathlib.Path(sys.argv[2])
md_raw = SRC.read_text(encoding='utf-8')
lines = md_raw.splitlines()

ACCENT = '#3b6ef6'
TEAL = '#0ea5a4'
TXT = '#1f2937'
MUTED = '#64748b'
BORDER = '#e2e8f0'


def _safe_url(u: str) -> str:
    raw = html.unescape(u).strip()
    if not re.match(r'^https?://[^\s"\'<>`]+$', raw, re.I):
        return ''
    return html.escape(raw, quote=True)


def inline(t: str) -> str:
    out = html.escape(t, quote=True)
    out = re.sub(
        r'!\[([^\]]*)\]\(([^)]+)\)',
        lambda m: (
            f'<img src="{_safe_url(m.group(2))}" alt="{m.group(1)}" style="display:block;max-width:100%;height:auto;margin:6px auto;border-radius:12px;border:1px solid {BORDER};box-shadow:0 8px 26px rgba(15,23,42,.12)">'
            if _safe_url(m.group(2)) else m.group(0)
        ),
        out,
    )
    out = re.sub(
        r'\[([^\]]+)\]\(([^)]+)\)',
        lambda m: (
            f'<a href="{_safe_url(m.group(2))}" rel="noopener noreferrer" style="color:{ACCENT};text-decoration:none;border-bottom:1px solid rgba(59,110,246,.35)">{m.group(1)}</a>'
            if _safe_url(m.group(2)) else m.group(0)
        ),
        out,
    )
    out = re.sub(
        r'&lt;(https?://[^&\s"\'<>]+)&gt;',
        lambda m: f'<a href="{_safe_url(m.group(1))}" rel="noopener noreferrer" style="color:{ACCENT};text-decoration:none">{m.group(1)}</a>',
        out,
    )
    out = re.sub(r'\*\*([^*]+)\*\*', rf'<strong style="color:#0f172a;font-weight:700">\1</strong>', out)
    out = re.sub(r'(?<!\*)\*([^*\n]+)\*(?!\*)', rf'<em style="color:{MUTED}">\1</em>', out)
    out = re.sub(r'`([^`]+)`',
                 rf'<code style="font-family:SFMono-Regular,Consolas,\'Liberation Mono\',Menlo,monospace;font-size:12.5px;color:#1e40af;background:#eef4ff;border:1px solid #dbe6ff;border-radius:5px;padding:1px 5px">\1</code>', out)
    return out


blocks = []
i = 0
n = len(lines)
while i < n:
    ln = lines[i]
    stripped = ln.strip()
    if not stripped:
        i += 1
        continue

    # 代码块
    if stripped.startswith('```'):
        i += 1
        buf = []
        while i < n and not lines[i].strip().startswith('```'):
            buf.append(lines[i])
            i += 1
        i += 1
        blocks.append(
            f'<pre style="margin:14px 0;background:#f6f8fc;border:1px solid {BORDER};border-left:3px solid {ACCENT};'
            f'border-radius:10px;padding:13px 16px;overflow:auto;font-size:13px;line-height:1.65;color:#334155">'
            f'<code style="font-family:SFMono-Regular,Consolas,\'Liberation Mono\',Menlo,monospace;font-size:13px;'
            f'white-space:pre;color:#334155">' + html.escape('\n'.join(buf)) + '</code></pre>')
        continue

    # 表格
    if stripped.startswith('|') and i + 1 < n and re.match(r'^\|[\s:|-]+\|$', lines[i + 1].strip()):
        header = [c.strip() for c in stripped.strip('|').split('|')]
        i += 2
        rows = []
        while i < n and lines[i].strip().startswith('|'):
            rows.append([c.strip() for c in lines[i].strip().strip('|').split('|')])
            i += 1
        th = ''.join(
            f'<th style="border-bottom:2px solid #cfdcfb;padding:10px 12px;background:#eef4ff;text-align:left;'
            f'font-size:13.5px;font-weight:700;color:#1e3a8a">{inline(c)}</th>' for c in header)
        trs = ''
        for k, row in enumerate(rows):
            bg = '#ffffff' if k % 2 == 0 else '#fafcff'
            trs += '<tr>' + ''.join(
                f'<td style="border-bottom:1px solid #edf1f7;padding:9px 12px;background:{bg};'
                f'font-size:13.5px;line-height:1.75;color:#334155;vertical-align:top">{inline(c)}</td>' for c in row) + '</tr>'
        blocks.append(
            f'<div style="margin:14px 0;overflow-x:auto;border:1px solid {BORDER};border-radius:12px">'
            f'<table style="border-collapse:collapse;width:100%;min-width:560px"><thead><tr>{th}</tr></thead>'
            f'<tbody>{trs}</tbody></table></div>')
        continue

    # 标题
    m = re.match(r'^(#{1,6})\s+(.*)$', stripped)
    if m:
        level = len(m.group(1))
        text = inline(m.group(2))
        if level == 1:
            blocks.append(f'<h1 style="font-size:29px;line-height:1.35;margin:6px 0 14px;color:#0f172a;font-weight:800;letter-spacing:-.3px">{text}</h1>')
        elif level == 2:
            blocks.append(
                f'<h2 style="font-size:21px;line-height:1.45;margin:34px 0 12px;padding-left:12px;border-left:4px solid {ACCENT};'
                f'color:#0f172a;font-weight:750;letter-spacing:-.2px">{text}</h2>')
        elif level == 3:
            blocks.append(f'<h3 style="font-size:17px;margin:22px 0 8px;color:#1e293b;font-weight:700">{text}</h3>')
        else:
            blocks.append(f'<h4 style="font-size:15px;margin:16px 0 6px;color:#1e293b;font-weight:700">{text}</h4>')
        i += 1
        continue

    # 分隔线
    if re.match(r'^-{3,}$', stripped):
        blocks.append(f'<hr style="border:0;border-top:1px solid {BORDER};margin:26px 0">')
        i += 1
        continue

    # 引用
    if stripped.startswith('>'):
        buf = []
        while i < n and lines[i].strip().startswith('>'):
            buf.append(lines[i].strip().lstrip('>').strip())
            i += 1
        blocks.append(
            f'<blockquote style="margin:14px 0;padding:12px 16px;background:#f0f6ff;border-left:4px solid {ACCENT};'
            f'border-radius:0 10px 10px 0;color:#475569;font-size:14.5px;line-height:1.85">'
            + inline(' '.join(buf)) + '</blockquote>')
        continue

    # 有序列表
    if re.match(r'^\d+\.\s', stripped):
        items = []
        while i < n and re.match(r'^\d+\.\s', lines[i].strip()):
            items.append(re.sub(r'^\d+\.\s+', '', lines[i].strip()))
            i += 1
        blocks.append('<ol style="margin:12px 0;padding-left:24px;color:#334155;font-size:15px;line-height:1.9">' +
                      ''.join(f'<li style="margin:5px 0">{inline(x)}</li>' for x in items) + '</ol>')
        continue

    # 无序列表
    if re.match(r'^[-*]\s', stripped):
        items = []
        while i < n and re.match(r'^[-*]\s', lines[i].strip()):
            items.append(re.sub(r'^[-*]\s+', '', lines[i].strip()))
            i += 1
        blocks.append('<ul style="margin:12px 0;padding-left:24px;color:#334155;font-size:15px;line-height:1.9">' +
                      ''.join(f'<li style="margin:5px 0">{inline(x)}</li>' for x in items) + '</ul>')
        continue

    # 普通段落（合并连续行）
    buf = [stripped]
    i += 1
    while i < n and lines[i].strip() and not re.match(
            r'^(#{1,6}\s|[-*]\s|\d+\.\s|\||>|```|-{3,}$)', lines[i].strip()):
        buf.append(lines[i].strip())
        i += 1
    text = ' '.join(buf)
    if re.fullmatch(r'!\[[^\]]*\]\([^)]+\)', text):
        blocks.append(f'<p style="margin:18px 0;text-align:center">{inline(text)}</p>')
    else:
        blocks.append(f'<p style="font-size:15.5px;line-height:1.95;margin:12px 0;color:#334155">{inline(text)}</p>')

body = '\n'.join(blocks)

md_escaped = re.sub(r'</script>', '<\\/script>', md_raw, flags=re.I)

doc = f'''<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>日志中心 1.7.8 · 发帖稿（一键复制富文本）</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background:
      radial-gradient(900px 420px at 85% -10%, rgba(59,110,246,.13), transparent 60%),
      radial-gradient(700px 380px at 5% 10%, rgba(14,165,164,.10), transparent 60%),
      #f4f6fb;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif; color: {TXT}; }}
  .topbar {{ position: sticky; top: 0; z-index: 20; backdrop-filter: blur(14px);
    background: rgba(255,255,255,.86); border-bottom: 1px solid rgba(15,23,42,.08); }}
  .topbar-in {{ max-width: 920px; margin: 0 auto; padding: 11px 22px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .brand {{ display: flex; align-items: center; gap: 9px; font-weight: 750; font-size: 14px; color: #0f172a; margin-right: auto; }}
  .brand i {{ width: 28px; height: 28px; border-radius: 9px; display: inline-flex; align-items: center; justify-content: center;
    background: linear-gradient(135deg,#4f8dff,#6f7cff 55%,#2dd4bf); color: #fff; font-style: normal; font-weight: 800; font-size: 13px; }}
  .brand small {{ font-weight: 500; color: {MUTED}; font-size: 12px; }}
  .btn {{ appearance: none; border: 0; cursor: pointer; border-radius: 10px; padding: 9px 15px; font-size: 13px; font-weight: 650;
    font-family: inherit; display: inline-flex; align-items: center; gap: 7px; transition: transform .15s, box-shadow .2s, background .2s; }}
  .btn.primary {{ color: #fff; background: linear-gradient(135deg,#3b6ef6,#5b6cff 50%,#12b5a6); box-shadow: 0 6px 18px rgba(59,110,246,.32); }}
  .btn.primary:hover {{ transform: translateY(-1px); box-shadow: 0 9px 24px rgba(59,110,246,.4); }}
  .btn.ghost {{ color: #334155; background: #fff; border: 1px solid {BORDER}; }}
  .btn.ghost:hover {{ border-color: #b9c6dc; }}
  .btn.ok {{ background: linear-gradient(135deg,#10b981,#0ea5a4) !important; }}
  .tip {{ max-width: 920px; margin: 14px auto 0; padding: 0 22px; font-size: 12.5px; color: {MUTED}; }}
  .paper {{ max-width: 920px; margin: 14px auto 48px; background: #fff; border: 1px solid rgba(15,23,42,.07);
    border-radius: 20px; padding: 38px 46px 42px; box-shadow: 0 18px 50px rgba(15,23,42,.08); }}
  #post {{ font-size: 15.5px; color: #334155; }}
  #post img {{ max-width: 100%; }}
  @media (max-width: 700px) {{
    .paper {{ margin: 10px 10px 30px; padding: 22px 18px 26px; border-radius: 16px; }}
    .brand small {{ display: none; }}
  }}
</style>
</head>
<body>
<div class="topbar">
  <div class="topbar-in">
    <div class="brand"><i>日</i>日志中心 1.7.8 发帖稿 <small>· 先复制，再粘贴到论坛编辑器</small></div>
    <button class="btn ghost" id="btnMd" type="button">复制 Markdown</button>
    <button class="btn primary" id="btnRich" type="button">📋 一键复制全文（带格式）</button>
  </div>
</div>
<div class="tip">用法：点右上角「一键复制全文（带格式）」，回到飞牛论坛的富文本编辑器按 <b>Ctrl+V</b> 粘贴；图片按外链地址自动加载。</div>
<div class="paper">
  <article id="post">
{body}
  </article>
</div>
<script type="text/plain" id="mdSrc">{md_escaped}</script>
<script>
(function () {{
  var state = document.getElementById('copyState');
  async function copyRich() {{
    var art = document.getElementById('post');
    var ok = false;
    try {{
      var htmlStr = art.innerHTML;
      if (navigator.clipboard && window.ClipboardItem) {{
        await navigator.clipboard.write([new ClipboardItem({{
          'text/html': new Blob([htmlStr], {{ type: 'text/html' }}),
          'text/plain': new Blob([art.innerText], {{ type: 'text/plain' }})
        }})]);
        ok = true;
      }}
    }} catch (e) {{ ok = false; }}
    if (!ok) {{
      try {{
        var range = document.createRange();
        range.selectNodeContents(art);
        var sel = window.getSelection();
        sel.removeAllRanges(); sel.addRange(range);
        ok = document.execCommand('copy');
        sel.removeAllRanges();
      }} catch (e) {{ ok = false; }}
    }}
    return ok;
  }}
  async function copyMd() {{
    var txt = document.getElementById('mdSrc').textContent;
    try {{
      if (navigator.clipboard && navigator.clipboard.writeText) {{ await navigator.clipboard.writeText(txt); return true; }}
    }} catch (e) {{}}
    try {{
      var ta = document.createElement('textarea'); ta.value = txt; ta.style.position = 'fixed'; ta.style.left = '-9999px';
      document.body.appendChild(ta); ta.select(); var ok = document.execCommand('copy'); ta.remove(); return ok;
    }} catch (e) {{ return false; }}
  }}
  function flash(btn, ok, okText) {{
    var old = btn.dataset.label || btn.textContent;
    btn.dataset.label = old;
    btn.classList.toggle('ok', !!ok);
    btn.textContent = ok ? okText : '复制失败，请手动全选复制';
    setTimeout(function () {{ btn.textContent = old; btn.classList.remove('ok'); }}, 2400);
  }}
  var b1 = document.getElementById('btnRich');
  var b2 = document.getElementById('btnMd');
  b1.addEventListener('click', async function () {{ flash(b1, await copyRich(), '✓ 已复制！去论坛 Ctrl+V 粘贴'); }});
  b2.addEventListener('click', async function () {{ flash(b2, await copyMd(), '✓ 已复制 Markdown 源码'); }});
}})();
</script>
</body>
</html>
'''

DST.parent.mkdir(parents=True, exist_ok=True)
DST.write_text(doc, encoding='utf-8')
print('wrote', DST, len(doc), 'bytes')
