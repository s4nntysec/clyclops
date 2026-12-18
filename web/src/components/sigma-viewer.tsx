// Minimal YAML highlighter. Every token is rendered as a React text node (never
// as HTML), so rule content can never inject markup.
export function SigmaViewer({ yaml }: { yaml: string }) {
  return (
    <pre className="overflow-x-auto rounded border border-slate-800 bg-slate-950 p-3 text-xs leading-5">
      <code>
        {yaml.split('\n').map((line, i) => {
          const comment = line.trimStart().startsWith('#')
          const m = /^(\s*(?:-\s+)?)([A-Za-z0-9_|.\-]+)(:)(.*)$/.exec(line)
          return (
            <div key={i}>
              {comment ? <span className="text-slate-500">{line}</span> : m ? (
                <>
                  <span>{m[1]}</span><span className="text-sky-300">{m[2]}</span><span>{m[3]}</span>
                  <span className="text-amber-200">{m[4]}</span>
                </>
              ) : <span className="text-amber-200">{line}</span>}
              {line === '' && '\u00a0'}
            </div>
          )
        })}
      </code>
    </pre>
  )
}
