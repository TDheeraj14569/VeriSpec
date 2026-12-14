import { useCallback, useMemo, useRef, useState, type KeyboardEvent } from 'react';

interface CppCodeEditorProps {
  value: string;
  onChange: (next: string) => void;
  ariaLabel?: string;
}

type TokKind = 'plain' | 'kw' | 'type' | 'prep' | 'str' | 'num' | 'comm' | 'op';

interface Tok {
  kind: TokKind;
  text: string;
}

const CPP_KEYWORDS = new Set([
  'alignas', 'alignof', 'and', 'auto', 'break', 'case', 'catch', 'class', 'const',
  'constexpr', 'continue', 'default', 'delete', 'do', 'else', 'enum', 'explicit',
  'extern', 'false', 'for', 'friend', 'if', 'inline', 'mutable', 'namespace', 'new',
  'noexcept', 'nullptr', 'operator', 'private', 'protected', 'public', 'return',
  'sizeof', 'static', 'static_assert', 'struct', 'switch', 'template', 'this',
  'throw', 'true', 'try', 'typedef', 'typename', 'using', 'virtual', 'volatile', 'while',
]);

const CPP_TYPES = new Set([
  'bool', 'char', 'double', 'float', 'int', 'long', 'short', 'signed', 'size_t',
  'int64_t', 'uint64_t', 'int32_t', 'uint32_t', 'unsigned', 'void', 'std',
  'vector', 'string', 'string_view', 'array', 'map', 'unordered_map', 'set',
  'unordered_set', 'pair', 'tuple', 'optional', 'variant', 'span',
]);

function tokenizeCppLine(line: string): Tok[] {
  const out: Tok[] = [];
  const trimmed = line.trimStart();
  if (trimmed.startsWith('#')) {
    return [{ kind: 'prep', text: line }];
  }
  let i = 0;
  const n = line.length;
  while (i < n) {
    const ch = line[i];
    if (ch === '/' && line[i + 1] === '/') {
      out.push({ kind: 'comm', text: line.slice(i) });
      break;
    }
    if (ch === '/' && line[i + 1] === '*') {
      const end = line.indexOf('*/', i + 2);
      const stop = end >= 0 ? end + 2 : n;
      out.push({ kind: 'comm', text: line.slice(i, stop) });
      i = stop;
      continue;
    }
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < n) {
        if (line[j] === '\\' && j + 1 < n) {
          j += 2;
        } else if (line[j] === ch) {
          j += 1;
          break;
        } else {
          j += 1;
        }
      }
      out.push({ kind: 'str', text: line.slice(i, j) });
      i = j;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[0-9a-fA-FxXuUlL._']/.test(line[j])) j++;
      out.push({ kind: 'num', text: line.slice(i, j) });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(line[j])) j++;
      const word = line.slice(i, j);
      const kind: TokKind = CPP_KEYWORDS.has(word)
        ? 'kw'
        : CPP_TYPES.has(word)
          ? 'type'
          : 'plain';
      out.push({ kind, text: word });
      i = j;
      continue;
    }
    if (/[{}()[\]<>=!+\-*/%&|^~?:;.,]/.test(ch)) {
      out.push({ kind: 'op', text: ch });
      i += 1;
      continue;
    }
    let j = i + 1;
    while (j < n && !/[A-Za-z0-9_"'/{}()[\]<>=!+\-*/%&|^~?:;.,]/.test(line[j])) j++;
    out.push({ kind: 'plain', text: line.slice(i, j) });
    i = j;
  }
  return out;
}

export function CppCodeEditor({ value, onChange, ariaLabel = 'Editable C++17 Implementation' }: CppCodeEditorProps) {
  const gutterRef = useRef<HTMLDivElement | null>(null);
  const preRef = useRef<HTMLPreElement | null>(null);
  const areaRef = useRef<HTMLTextAreaElement | null>(null);
  const [activeLine, setActiveLine] = useState<number>(0);

  const lines = useMemo(() => (value || '').split(/\r?\n/), [value]);
  const tokenizedLines = useMemo(() => lines.map(tokenizeCppLine), [lines]);

  const handleScroll = useCallback(() => {
    const area = areaRef.current;
    if (!area) return;
    if (preRef.current) {
      preRef.current.scrollTop = area.scrollTop;
      preRef.current.scrollLeft = area.scrollLeft;
    }
    if (gutterRef.current) {
      gutterRef.current.scrollTop = area.scrollTop;
    }
  }, []);

  const syncCursorLine = useCallback(() => {
    const area = areaRef.current;
    if (!area) return;
    const pos = area.selectionStart ?? 0;
    const lineIdx = area.value.slice(0, pos).split(/\r?\n/).length - 1;
    setActiveLine(lineIdx);
  }, []);

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Tab') {
      e.preventDefault();
      const area = e.currentTarget;
      const start = area.selectionStart;
      const end = area.selectionEnd;
      const updated = `${value.slice(0, start)}    ${value.slice(end)}`;
      onChange(updated);
      window.requestAnimationFrame(() => {
        area.selectionStart = area.selectionEnd = start + 4;
      });
    }
  };

  return (
    <div className="code-wrap">
      <div ref={gutterRef} className="code-gutter" aria-hidden="true">
        {lines.map((_, idx) => (
          <div key={idx} className={idx === activeLine ? 'code-gutter-line active' : 'code-gutter-line'}>
            {idx + 1}
          </div>
        ))}
      </div>

      <div className="code-stage">
        <pre ref={preRef} className="code-highlight-layer" aria-hidden="true">
          {tokenizedLines.map((toks, idx) => (
            <div key={idx} className={`code-hl-line ${idx === activeLine ? 'active' : ''}`}>
              {toks.length === 0 ? (
                <span> </span>
              ) : (
                toks.map((tok, ti) => (
                  <span key={ti} className={`tok-${tok.kind}`}>
                    {tok.text}
                  </span>
                ))
              )}
            </div>
          ))}
        </pre>

        <textarea
          ref={areaRef}
          className="code-editor-overlay"
          value={value}
          onChange={(e) => {
            onChange(e.target.value);
            syncCursorLine();
          }}
          onScroll={handleScroll}
          onClick={syncCursorLine}
          onKeyUp={syncCursorLine}
          onKeyDown={handleKeyDown}
          spellCheck={false}
          aria-label={ariaLabel}
        />
      </div>
    </div>
  );
}
