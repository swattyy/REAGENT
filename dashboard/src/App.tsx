import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { TooltipProvider } from '@/components/ui/tooltip'
import { SidebarProvider } from '@/components/ui/sidebar'
import { AppLayout } from '@/components/layout/app-layout'
import { LiveDashboard } from '@/pages/live-dashboard'
import { ReportDashboard } from '@/pages/report-dashboard'

export default function App() {
  return (
    <BrowserRouter>
      <TooltipProvider>
        <SidebarProvider>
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
