// Minimal YAML highlighter. Every token is rendered as a React text node (never
// as HTML), so rule content can never inject markup.
export function SigmaViewer({ yaml }: { yaml: string }) {
  return (
    <pre className="overflow-x-auto rounded-md border border-border bg-background/70 p-3 text-xs leading-5">
      <code>
        {yaml.split('\n').map((line, i) => {
          const comment = line.trimStart().startsWith('#')
          const m = /^(\s*(?:-\s+)?)([A-Za-z0-9_|.\-]+)(:)(.*)$/.exec(line)
          return (
            <div key={i}>
              {comment ? <span className="text-muted-foreground">{line}</span> : m ? (
                <>
                  <span>{m[1]}</span><span className="text-accent">{m[2]}</span><span>{m[3]}</span>
                  <span className="text-blue-200">{m[4]}</span>
                </>
              ) : <span className="text-blue-200">{line}</span>}
              {line === '' && '\u00a0'}
            </div>
          )
        })}
      </code>
    </pre>
  )
}
