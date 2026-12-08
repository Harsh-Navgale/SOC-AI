import { useState } from 'react'
import { IconCopy } from '../components/icons.jsx'

function formatInline(text, keyPrefix) {
  const parts = text.split(/(\*\*[^*]+\*\*)/g)
  return parts.map((part, i) =>
    part.startsWith('**') && part.endsWith('**')
      ? <strong key={`${keyPrefix}-${i}`}>{part.slice(2, -2)}</strong>
      : <span key={`${keyPrefix}-${i}`}>{part}</span>
  )
}

// Lightweight markdown-ish rendering (bold + bullet lists + paragraphs) without pulling in
// a full markdown dependency — the model's plain-text responses only need this much.
function renderTextBlock(text, keyPrefix) {
  const lines = text.split('\n')
  const blocks = []
  let listBuffer = []

  const flushList = () => {
    if (listBuffer.length) {
      blocks.push(
        <ul key={`${keyPrefix}-ul-${blocks.length}`}>
          {listBuffer.map((item, i) => <li key={i}>{formatInline(item, `${keyPrefix}-li-${blocks.length}-${i}`)}</li>)}
        </ul>
      )
      listBuffer = []
    }
  }

  lines.forEach((line, i) => {
    const trimmed = line.trim()
    if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
      listBuffer.push(trimmed.slice(2))
    } else {
      flushList()
      if (trimmed) blocks.push(<p key={`${keyPrefix}-p-${i}`}>{formatInline(trimmed, `${keyPrefix}-p-${i}`)}</p>)
    }
  })
  flushList()
  return blocks
}

function CodeBlock({ raw }) {
  const [copied, setCopied] = useState(false)
  const inner = raw.slice(3, -3)
  const firstNewline = inner.indexOf('\n')
  const firstLine = (firstNewline === -1 ? inner : inner.slice(0, firstNewline)).trim()
  const hasLangTag = firstNewline !== -1 && /^[a-zA-Z0-9_+-]{1,20}$/.test(firstLine)
  const lang = hasLangTag ? firstLine : ''
  const code = (hasLangTag ? inner.slice(firstNewline + 1) : inner).replace(/\n$/, '')

  const handleCopy = () => {
    navigator.clipboard.writeText(code)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  return (
    <div className="code-block">
      <div className="code-block-header">
        <span className="mono">{lang || 'text'}</span>
        <button className="code-block-copy" onClick={handleCopy}>
          {copied ? 'Copied' : <><IconCopy width={12} height={12} /> Copy</>}
        </button>
      </div>
      <pre><code>{code}</code></pre>
    </div>
  )
}

// Shared by AIChat (Ask AI answers) and SystemHealth (Diagnose with AI) — any AI response
// rendered as plain text needs this, since the model's output is markdown-ish by default.
export function renderAnswer(text) {
  const segments = text.split(/(```[\s\S]*?```)/g)
  return segments.map((segment, i) =>
    segment.startsWith('```') && segment.endsWith('```') && segment.length >= 6
      ? <CodeBlock key={`seg-${i}`} raw={segment} />
      : <div key={`seg-${i}`}>{renderTextBlock(segment, `seg-${i}`)}</div>
  )
}
