// Brand and the switch between the two screens. Same row at the top of both sidebars.
import Link from 'next/link';

function Mark() {
  return (
    <svg viewBox="0 0 24 30" className="h-6 w-auto shrink-0" fill="none" aria-hidden>
      <path d="M12 1.2 22.8 5v10.6c0 6.4-4.6 11-10.8 13.2C5.8 26.6 1.2 22 1.2 15.6V5Z" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
      <g fill="currentColor">
        {[8.5, 13, 17.5, 22].map((y, row) =>
          [7.4, 12, 16.6].map((x, col) => <circle key={`${row}${col}`} cx={x} cy={y} r={row === 1 && col === 1 ? 2.4 : 1.35} />),
        )}
      </g>
    </svg>
  );
}

const SCREENS = [
  { href: '/mentor', label: 'Incidents' },
  { href: '/', label: 'Chat' },
];

export default function AppNav({ current }: { current: '/mentor' | '/' }) {
  return (
    <>
      <span className="flex items-center gap-2 text-foreground">
        <Mark />
        <span className="text-lg font-semibold leading-none tracking-tight">grit</span>
      </span>
      <nav aria-label="Screens" className="ml-auto flex">
        {SCREENS.map((s) => (
          <Link
            key={s.href}
            href={s.href}
            aria-current={s.href === current ? 'page' : undefined}
            className={`focus-ring flex h-11 items-center rounded-md px-2.5 text-[13px] font-medium transition-colors md:h-8 ${
              s.href === current ? 'bg-muted text-foreground' : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            {s.label}
          </Link>
        ))}
      </nav>
    </>
  );
}
