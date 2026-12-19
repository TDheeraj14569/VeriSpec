import { useCallback, useMemo, useRef, useState, type KeyboardEvent } from 'react';

interface CppCodeEditorProps {
  value: string;
  onChange: (next: string) => void;
  ariaLabel?: string;
}

export type TokKind = 'plain' | 'kw' | 'type' | 'prep' | 'str' | 'num' | 'comm' | 'op';

export interface Tok {
  kind: TokKind;
  text: string;
}

const CPP_KEYWORDS = new Set([
  'alignas', 'alignof', 'and', 'and_eq', 'asm', 'auto', 'bitand', 'bitor', 'break',
  'case', 'catch', 'class', 'compl', 'const', 'constexpr', 'const_cast', 'continue',
  'default', 'delete', 'do', 'dynamic_cast', 'else', 'enum', 'explicit', 'export',
  'extern', 'false', 'for', 'friend', 'goto', 'if', 'inline', 'mutable', 'namespace',
  'new', 'noexcept', 'not', 'not_eq', 'nullptr', 'operator', 'or', 'or_eq', 'private',
  'protected', 'public', 'register', 'reinterpret_cast', 'return', 'sizeof', 'static',
  'static_assert', 'static_cast', 'struct', 'switch', 'template', 'this', 'throw',
  'true', 'try', 'typedef', 'typeid', 'typename', 'union', 'using', 'virtual',
  'volatile', 'while', 'xor', 'xor_eq',
]);

const CPP_TYPES = new Set([
  'bool', 'char', 'char16_t', 'char32_t', 'double', 'float', 'int', 'long', 'short',
  'signed', 'size_t', 'ptrdiff_t', 'int8_t', 'uint8_t', 'int16_t', 'uint16_t',
  'int32_t', 'uint32_t', 'int64_t', 'uint64_t', 'unsigned', 'void', 'wchar_t', 'std',
  'vector', 'string', 'string_view', 'array', 'map', 'unordered_map', 'set',
  'unordered_set', 'pair', 'tuple', 'optional', 'variant', 'any', 'byte',
]);

const RAW_STR_PREFIX_RE = /^(?:u8|u|U|L)?R"([^\s()\\]{0,16})\(/;
const PREFIXED_STR_OR_CHAR_RE = /^(?:u8|u|U|L)(?=["'])/;
const HEX_FLOAT_RE = /^0[xX](?:[0-9a-fA-F']+(?:\.[0-9a-fA-F']*)?|\.[0-9a-fA-F']+)[pP][+-]?[0-9']+[fFlL]?/;
const HEX_INT_RE = /^0[xX][0-9a-fA-F']+(?:[uUlLzZ]*)/;
const BIN_INT_RE = /^0[bB][01']+(?:[uUlLzZ]*)/;
const DEC_NUM_RE = /^(?:[0-9][0-9']*(?:\.[0-9']*)?|\.[0-9][0-9']*)(?:[eE][+-]?[0-9][0-9']*)?(?:[uUlLfFzZ]*)/;

function matchNumericLiteral(slice: string): string | null {
  for (const re of [HEX_FLOAT_RE, HEX_INT_RE, BIN_INT_RE, DEC_NUM_RE]) {
    const m = re.exec(slice);
    if (m && m[0]) return m[0];
  }
  return null;
}

type LexState =
  | { mode: 'normal' }
  | { mode: 'block_comment' }
  | { mode: 'raw_string'; endMarker: string }
  | { mode: 'preprocessor_cont' };

function _endsWithLineContinuation(segment: string): boolean {
  const trimmedRight = segment.replace(/\r$/, '');
  let backslashes = 0;
  for (let k = trimmedRight.length - 1; k >= 0 && trimmedRight[k] === '\\'; k--) {
    backslashes += 1;
  }
  return backslashes % 2 === 1;
}

function _findUnquotedBlockComment(line: string): number {
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\') {
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '/' && line[i + 1] === '/') {
      return -1;
    } else if (ch === '/' && line[i + 1] === '*') {
      return i;
    }
  }
  return -1;
}

/** Stateful multi-line C++17 lexer supporting block comments, raw strings, preprocessor continuations, string/char prefixes, and numeric literals. */
export function tokenizeCppDocument(source: string): Tok[][] {
  const rawLines = (source || '').split(/\r?\n/);
  const result: Tok[][] = [];
  let state: LexState = { mode: 'normal' };

  for (const line of rawLines) {
    const out: Tok[] = [];
    const n = line.length;
    let i = 0;

    if (state.mode === 'preprocessor_cont' || (state.mode === 'normal' && /^\s*#/.test(line))) {
      const commentStart = _findUnquotedBlockComment(line);
      if (commentStart < 0) {
        out.push({ kind: 'prep', text: line });
        state = _endsWithLineContinuation(line) ? { mode: 'preprocessor_cont' } : { mode: 'normal' };
        result.push(out);
        continue;
      }
      out.push({ kind: 'prep', text: line.slice(0, commentStart) });
      i = commentStart;
      state = { mode: 'normal' };
    }

    while (i < n) {
      if (state.mode === 'block_comment') {
        const end = line.indexOf('*/', i);
        if (end < 0) {
          out.push({ kind: 'comm', text: line.slice(i) });
          i = n;
        } else {
          out.push({ kind: 'comm', text: line.slice(i, end + 2) });
          i = end + 2;
          state = { mode: 'normal' };
        }
        continue;
      }

      if (state.mode === 'raw_string') {
        const end = line.indexOf(state.endMarker, i);
        if (end < 0) {
          out.push({ kind: 'str', text: line.slice(i) });
          i = n;
        } else {
          const stop = end + state.endMarker.length;
          out.push({ kind: 'str', text: line.slice(i, stop) });
          i = stop;
          state = { mode: 'normal' };
        }
        continue;
      }

      const rest = line.slice(i);
      const rawMatch = RAW_STR_PREFIX_RE.exec(rest);
      if (rawMatch) {
        const prefixLen = rawMatch[0].length;
        const endMarker = `)${rawMatch[1]}"`;
        const closePos = line.indexOf(endMarker, i + prefixLen);
        if (closePos < 0) {
          out.push({ kind: 'str', text: line.slice(i) });
          state = { mode: 'raw_string', endMarker };
          i = n;
        } else {
          const stop = closePos + endMarker.length;
          out.push({ kind: 'str', text: line.slice(i, stop) });
          i = stop;
        }
        continue;
      }

      const prefStrMatch = PREFIXED_STR_OR_CHAR_RE.exec(rest);
      if (prefStrMatch) {
        const quoteIdx = i + prefStrMatch[0].length;
        const qChar = line[quoteIdx];
        let j = quoteIdx + 1;
        while (j < n) {
          if (line[j] === '\\' && j + 1 < n) {
            j += 2;
          } else if (line[j] === qChar) {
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

      const ch = line[i];
      if (ch === '/' && line[i + 1] === '/') {
        out.push({ kind: 'comm', text: line.slice(i) });
        break;
      }
      if (ch === '/' && line[i + 1] === '*') {
        const end = line.indexOf('*/', i + 2);
        if (end < 0) {
          out.push({ kind: 'comm', text: line.slice(i) });
          state = { mode: 'block_comment' };
          i = n;
        } else {
          out.push({ kind: 'comm', text: line.slice(i, end + 2) });
          i = end + 2;
        }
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
      if (/[0-9]/.test(ch) || (ch === '.' && /[0-9]/.test(line[i + 1] || ''))) {
        const num = matchNumericLiteral(rest);
        if (num) {
          out.push({ kind: 'num', text: num });
          i += num.length;
          continue;
        }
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

    result.push(out);
  }
  return result;
}

export function CppCodeEditor({ value, onChange, ariaLabel = 'Editable C++17 Implementation' }: CppCodeEditorProps) {
  const gutterRef = useRef<HTMLDivElement | null>(null);
  const preRef = useRef<HTMLPreElement | null>(null);
  const areaRef = useRef<HTMLTextAreaElement | null>(null);
  const [activeLine, setActiveLine] = useState<number>(0);

  const lines = useMemo(() => (value || '').split(/\r?\n/), [value]);
  const tokenizedLines = useMemo(() => tokenizeCppDocument(value), [value]);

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
          onSelect={syncCursorLine}
          onKeyDown={handleKeyDown}
          spellCheck={false}
          aria-label={ariaLabel}
        />
      </div>
    </div>
  );
}
