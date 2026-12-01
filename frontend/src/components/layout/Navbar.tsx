import { Link, useLocation } from 'react-router-dom'
import { Shield, Sun, Moon, Menu, X } from 'lucide-react'
import { useState } from 'react'
import { cn } from '@/lib/utils'
import { useTheme } from '@/hooks/useTheme'

const NAV_LINKS = [
  { to: '/', label: 'Home' },
  { to: '/scan', label: 'Scan' },
  { to: '/history', label: 'History' },
  { to: '/learn', label: 'Learn' },
  { to: '/about', label: 'About' },
]

export function Navbar() {
  const { theme, toggle } = useTheme()
  const location = useLocation()
  const [mobileOpen, setMobileOpen] = useState(false)

  return (
    <header className="sticky top-0 z-40 border-b border-[var(--border)] bg-navy-900/80 backdrop-blur-md">
      <nav
        className="mx-auto flex max-w-7xl items-center justify-between px-4 h-16"
        aria-label="Main navigation"
      >
        {/* Logo */}
        <Link to="/" className="flex items-center gap-2 group" aria-label="DNSGuard home">
          <div className="rounded-lg bg-cyan/10 p-1.5 group-hover:bg-cyan/20 transition-colors">
            <Shield className="h-5 w-5 text-cyan" aria-hidden="true" />
          </div>
          <span className="font-semibold text-slate-100">
            DNS<span className="text-cyan">Guard</span>
          </span>
        </Link>

        {/* Desktop nav */}
        <ul className="hidden md:flex items-center gap-1" role="list">
          {NAV_LINKS.map(({ to, label }) => {
            const active =
              to === '/' ? location.pathname === '/' : location.pathname.startsWith(to)
            return (
              <li key={to}>
                <Link
                  to={to}
                  className={cn(
                    'px-3 py-2 rounded-lg text-sm font-medium transition-colors',
                    active
                      ? 'bg-cyan/10 text-cyan'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-navy-700',
                  )}
                  aria-current={active ? 'page' : undefined}
                >
                  {label}
                </Link>
              </li>
            )
          })}
        </ul>

        {/* Theme toggle + mobile menu btn */}
        <div className="flex items-center gap-2">
          <button
            onClick={toggle}
            className="rounded-lg p-2 text-slate-400 hover:text-slate-100 hover:bg-navy-700 transition-colors"
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
          >
            {theme === 'dark' ? (
              <Sun className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Moon className="h-4 w-4" aria-hidden="true" />
            )}
          </button>
          <button
            className="md:hidden rounded-lg p-2 text-slate-400 hover:text-slate-100 hover:bg-navy-700"
            onClick={() => setMobileOpen((o) => !o)}
            aria-label="Toggle mobile menu"
            aria-expanded={mobileOpen}
          >
            {mobileOpen ? (
              <X className="h-5 w-5" aria-hidden="true" />
            ) : (
              <Menu className="h-5 w-5" aria-hidden="true" />
            )}
          </button>
        </div>
      </nav>

      {/* Mobile nav */}
      {mobileOpen && (
        <div className="md:hidden border-t border-[var(--border)] bg-navy-900 px-4 pb-4">
          <ul className="flex flex-col gap-1 mt-3" role="list">
            {NAV_LINKS.map(({ to, label }) => {
              const active =
                to === '/' ? location.pathname === '/' : location.pathname.startsWith(to)
              return (
                <li key={to}>
                  <Link
                    to={to}
                    onClick={() => setMobileOpen(false)}
                    className={cn(
                      'block px-3 py-2 rounded-lg text-sm font-medium transition-colors',
                      active
                        ? 'bg-cyan/10 text-cyan'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-navy-700',
                    )}
                    aria-current={active ? 'page' : undefined}
                  >
                    {label}
                  </Link>
                </li>
              )
            })}
          </ul>
        </div>
      )}
    </header>
  )
}
