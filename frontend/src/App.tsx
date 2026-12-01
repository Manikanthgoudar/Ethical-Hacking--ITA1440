import { BrowserRouter, Routes, Route } from 'react-router-dom'
import { Layout } from '@/components/layout/Layout'
import { LandingPage } from '@/pages/LandingPage'
import { ScanPage } from '@/pages/ScanPage'
import { ResultsPage } from '@/pages/ResultsPage'
import { HistoryPage } from '@/pages/HistoryPage'
import { LearnPage } from '@/pages/LearnPage'
import { AboutPage } from '@/pages/AboutPage'
import { useToast } from '@/hooks/useToast'
import { ToastContainer } from '@/components/ui/ToastContainer'
import { createContext, useContext } from 'react'

export type ToastFn = ReturnType<typeof useToast>['toast']

export const ToastContext = createContext<ToastFn>(() => {})
export const useAppToast = () => useContext(ToastContext)

function AppInner() {
  const { toasts, toast, dismiss } = useToast()
  return (
    <ToastContext.Provider value={toast}>
      <BrowserRouter>
        <Routes>
          <Route element={<Layout />}>
            <Route path="/" element={<LandingPage />} />
            <Route path="/scan" element={<ScanPage />} />
            <Route path="/results/:id" element={<ResultsPage />} />
            <Route path="/history" element={<HistoryPage />} />
            <Route path="/learn" element={<LearnPage />} />
            <Route path="/about" element={<AboutPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
      <ToastContainer toasts={toasts} dismiss={dismiss} />
    </ToastContext.Provider>
  )
}

export default function App() {
  return <AppInner />
}
