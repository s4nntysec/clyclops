// SOOW SIGMA brand marks. LogoMark is the interlocking "swirl" glyph (drawn with
// currentColor so it inherits text colour); LogoTile is the glyph on the signature
// cobalt tile used in the sidebar and sign-in header.

export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" fill="none" className={className} aria-hidden>
      <path
        d="M45.5 17 A15 15 0 1 0 32 32 A15 15 0 1 1 18.5 47"
        stroke="currentColor"
        strokeWidth={8}
        strokeLinecap="round"
      />
    </svg>
  )
}

export function LogoTile({ className = '', mark = 'h-5 w-5' }: { className?: string; mark?: string }) {
  return (
    <span
      className={`relative inline-flex items-center justify-center overflow-hidden rounded-lg bg-gradient-to-br from-[hsl(var(--brand-bright))] to-[hsl(var(--brand-deep))] text-white shadow-[0_6px_20px_-6px_hsl(var(--brand)/0.7)] ${className}`}
    >
      {/* signature quarter-circle, echoing the brand banner */}
      <span className="pointer-events-none absolute -right-2 -top-2 h-1/2 w-1/2 rounded-bl-full bg-white/15" aria-hidden />
      <LogoMark className={`relative ${mark}`} />
    </span>
  )
}
