import { useEffect } from 'react'
import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router-dom'
import { TooltipProvider } from '@/components/ui/tooltip'
import { SidebarProvider } from '@/components/ui/sidebar'
import { AppLayout } from '@/components/layout/app-layout'
import { LiveDashboard } from '@/pages/live-dashboard'
import { ReportDashboard } from '@/pages/report-dashboard'

function PageTitle() {
  const location = useLocation()
  useEffect(() => {
    const title = location.pathname === '/live' ? 'Live Investigation' : 'Investigation Report'
    document.title = `Reagent | ${title}`
  }, [location.pathname])
  return null
}

export default function App() {
  return (
    <BrowserRouter>
      <TooltipProvider>
        <SidebarProvider>
          <PageTitle />
          <AppLayout>
            <Routes>
              <Route path="/" element={<Navigate to="/live" replace />} />
              <Route path="/live" element={<LiveDashboard />} />
              <Route path="/report" element={<ReportDashboard />} />
            </Routes>
          </AppLayout>
        </SidebarProvider>
      </TooltipProvider>
    </BrowserRouter>
  )
}
