import { Component, type ReactNode, type ErrorInfo } from 'react'

interface Props {
  children: ReactNode
}
interface State {
  hasError: boolean
  error: Error | null
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false, error: null }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error }
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error('DNSGuard ErrorBoundary caught:', error, errorInfo)
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen flex items-center justify-center bg-navy-900 p-8">
          <div className="card max-w-lg p-8 text-center" role="alert">
            <h1 className="text-xl font-bold text-critical mb-3">Something went wrong</h1>
            <p className="text-sm text-slate-400 mb-4">
              An unexpected error occurred while rendering this page. Your scan data is safe.
            </p>
            <pre className="text-xs text-slate-500 bg-navy-950 rounded-lg p-3 overflow-auto mb-4 text-left">
              {this.state.error?.message ?? 'Unknown error'}
            </pre>
            <button
              onClick={() => window.location.reload()}
              className="bg-cyan text-navy-900 font-semibold px-4 py-2 rounded-xl hover:bg-cyan-hover transition-colors"
            >
              Reload page
            </button>
          </div>
        </div>
      )
    }
    return this.props.children
  }
}
