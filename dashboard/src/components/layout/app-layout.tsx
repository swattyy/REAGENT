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
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-primary/10 ring-1 ring-primary/25 text-[11px] font-extrabold text-primary shadow-[0_0_16px_oklch(0.72_0.15_195/0.1)]">
              RE
            </div>
            <div>
              <div className="text-sm font-bold tracking-wide gradient-title">REAGENT</div>
              <div className="text-[10px] font-medium uppercase tracking-[0.15em] text-muted-foreground">
                DFIR Agent
              </div>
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
            <div className="flex h-8 w-8 items-center justify-center rounded-full bg-primary/20 text-xs font-bold text-primary">
              SW
            </div>
            <div className="text-xs">
              <div className="font-semibold text-foreground">Skyler Watson</div>
              <div className="text-muted-foreground">SANS AI Hackathon</div>
            </div>
          </div>
        </SidebarFooter>
      </Sidebar>

      <SidebarInset>
        {/* Ambient background blobs */}
        <div className="ambient-blob ambient-blob-1" />
        <div className="ambient-blob ambient-blob-2" />
        <div className="ambient-blob ambient-blob-3" />

        <header className="flex h-12 items-center gap-2 border-b border-border/50 px-5 relative z-10">
          <SidebarTrigger className="-ml-1" />
          <Separator orientation="vertical" className="mr-2 h-4" />
          <span className="text-xs font-medium uppercase tracking-widest text-muted-foreground">
            {location.pathname === '/live' ? 'Live Investigation' : 'Investigation Report'}
          </span>
        </header>
        <main className="flex-1 overflow-y-auto overflow-x-hidden min-w-0 relative z-10">
          {children}
        </main>
      </SidebarInset>
    </>
  )
}
