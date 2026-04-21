import type { ReactNode } from 'react'
import { useLocation, useNavigate, Link } from 'react-router-dom'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarTrigger,
} from '@/components/ui/sidebar'
import { Separator } from '@/components/ui/separator'
import {
  Activity,
  FileText,
  Shield,
  Search,
  Bug,
  Network,
  Clock,
  GitBranch,
  Crosshair,
  Terminal,
} from 'lucide-react'

const navSections = [
  {
    label: 'Investigation',
    items: [
      { title: 'Live Dashboard', icon: Activity, path: '/live' },
      { title: 'Report', icon: FileText, path: '/report' },
    ],
  },
  {
    label: 'Analysis',
    items: [
      { title: 'Findings', icon: Search, path: '/report?tab=findings' },
      { title: 'IOCs', icon: Bug, path: '/report?tab=iocs' },
      { title: 'MITRE ATT&CK', icon: Shield, path: '/report?tab=mitre' },
      { title: 'Network Map', icon: Network, path: '/report?tab=network' },
      { title: 'Process Tree', icon: GitBranch, path: '/report?tab=proctree' },
    ],
  },
  {
    label: 'Evidence',
    items: [
      { title: 'Timeline', icon: Clock, path: '/report?tab=timeline' },
      { title: 'YARA Rules', icon: Crosshair, path: '/report?tab=yara' },
      { title: 'Audit Log', icon: Terminal, path: '/report?tab=audit' },
    ],
  },
]

export function AppLayout({ children }: { children: ReactNode }) {
  const location = useLocation()
  const navigate = useNavigate()

  return (
    <>
      <Sidebar>
        <SidebarHeader className="p-4">
          <Link to="/" className="flex items-center gap-3 no-underline">
            <div className="relative flex h-10 w-10 items-center justify-center rounded-md bg-[#d4a017] text-[13px] font-black tracking-[0.04em] text-[#0d0f0e] shadow-[0_0_18px_rgba(212,160,23,0.35)]">
              RE
            </div>
            <div className="leading-none">
              <div className="text-[19px] font-black tracking-[0.16em] text-[#e8e0d0]">REAGENT</div>
              <div className="classification-label mt-1.5">DFIR Agent</div>
            </div>
          </Link>
        </SidebarHeader>

        <SidebarContent>
          {navSections.map((section) => (
            <SidebarGroup key={section.label}>
              <SidebarGroupLabel>{section.label}</SidebarGroupLabel>
              <SidebarGroupContent>
                <SidebarMenu>
                  {section.items.map((item) => (
                    <SidebarMenuItem key={item.title}>
                      <SidebarMenuButton
                        isActive={location.pathname === item.path.split('?')[0] &&
                          (!item.path.includes('?') || location.search === '?' + item.path.split('?')[1])}
                        onClick={() => navigate(item.path)}
                        className="cursor-pointer"
                      >
                        <item.icon className="h-4 w-4" />
                        <span>{item.title}</span>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  ))}
                </SidebarMenu>
              </SidebarGroupContent>
            </SidebarGroup>
          ))}
        </SidebarContent>

        <SidebarFooter className="p-4">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-[#d4a017]/15 ring-1 ring-[#d4a017]/35 text-[11px] font-bold text-[#d4a017]">
              SW
            </div>
            <div className="text-xs leading-tight">
              <div className="font-semibold text-[#e8e0d0]">Skyler Watson</div>
              <div className="mission-label mt-0.5" style={{ letterSpacing: '0.18em' }}>SANS / FIND EVIL 2026</div>
            </div>
          </div>
        </SidebarFooter>
      </Sidebar>

      <SidebarInset>
        {/* Ambient field */}
        <div className="ambient-blob ambient-blob-1" />
        <div className="ambient-blob ambient-blob-2" />

        <header className="flex h-14 items-center gap-3 border-b border-[#1e2020] px-6 relative z-10">
          <SidebarTrigger className="-ml-1 text-[#8a8070] hover:text-[#d4a017]" />
          <Separator orientation="vertical" className="mr-1 h-4 bg-[#1e2020]" />
          <span className="page-title">
            {location.pathname === '/live' ? 'Live Investigation' : 'Investigation Report'}
          </span>
          <span className="ml-auto classification-label text-[#8a8070]/70">
            CLASSIFIED / INTERNAL
          </span>
        </header>
        <main className="flex-1 overflow-y-auto overflow-x-hidden min-w-0 relative z-10">
          {children}
        </main>
      </SidebarInset>
    </>
  )
}
