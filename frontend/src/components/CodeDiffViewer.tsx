import { useMemo } from 'react';

interface CodeDiffViewerProps {
  initialCode: string;
  finalCode: string;
  initialHash?: string | null;
  finalHash?: string | null;
}

interface DiffLine {
  lineNum: number;
  text: string;
  kind: 'same' | 'added' | 'removed';
}

function computeSideBySideLcs(leftText: string, rightText: string): { left: DiffLine[]; right: DiffLine[] } {
  const a = leftText.split(/\r?\n/);
  const b = rightText.split(/\r?\n/);
  const m = a.length;
  const n = b.length;

  // Bounded DP table for clean line alignment
  if (m * n > 250_000) {
    const bSet = new Set(b);
    const aSet = new Set(a);
    return {
      left: a.map((text, idx) => ({ lineNum: idx + 1, text, kind: bSet.has(text) ? 'same' : 'removed' })),
      right: b.map((text, idx) => ({ lineNum: idx + 1, text, kind: aSet.has(text) ? 'same' : 'added' })),
    };
  }

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = m - 1; i >= 0; --i) {
    for (let j = n - 1; j >= 0; --j) {
      dp[i][j] = a[i] === b[j] ? 1 + dp[i + 1][j + 1] : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const left: DiffLine[] = [];
  const right: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      left.push({ lineNum: i + 1, text: a[i], kind: 'same' });
      right.push({ lineNum: j + 1, text: b[j], kind: 'same' });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      left.push({ lineNum: i + 1, text: a[i], kind: 'removed' });
      i++;
    } else {
      right.push({ lineNum: j + 1, text: b[j], kind: 'added' });
      j++;
    }
  }
  while (i < m) {
    left.push({ lineNum: i + 1, text: a[i], kind: 'removed' });
    i++;
  }
  while (j < n) {
    right.push({ lineNum: j + 1, text: b[j], kind: 'added' });
    j++;
  }
  return { left, right };
}

export function CodeDiffViewer({ initialCode, finalCode, initialHash, finalHash }: CodeDiffViewerProps) {
  const { left, right } = useMemo(
    () => computeSideBySideLcs(initialCode || '', finalCode || ''),
    [initialCode, finalCode],
  );

  return (
    <div className="diff-grid">
      <div className="diff-col">
        <div className="diff-col-head">
          <span>Initial Revision</span>
          <span className="mono">{initialHash ? initialHash.slice(0, 12) : 'initial'}</span>
        </div>
        <div style={{ overflow: 'auto', flex: 1 }}>
          {left.map((row, idx) => (
            <div key={`l-${idx}`} className={`diff-line ${row.kind}`}>
              <span className="diff-ln">{row.lineNum}</span>
              <span className="diff-sign">{row.kind === 'removed' ? '-' : ' '}</span>
              <span className="diff-code">{row.text || ' '}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="diff-col">
        <div className="diff-col-head">
          <span>Current / Final Revision</span>
          <span className="mono">{finalHash ? finalHash.slice(0, 12) : 'edited'}</span>
        </div>
        <div style={{ overflow: 'auto', flex: 1 }}>
          {right.map((row, idx) => (
            <div key={`r-${idx}`} className={`diff-line ${row.kind}`}>
              <span className="diff-ln">{row.lineNum}</span>
              <span className="diff-sign">{row.kind === 'added' ? '+' : ' '}</span>
              <span className="diff-code">{row.text || ' '}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
