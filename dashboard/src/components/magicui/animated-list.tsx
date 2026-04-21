import { AnimatePresence, motion } from 'framer-motion'
import React from 'react'
import { cn } from '@/lib/utils'

export function AnimatedListItem({
  children,
  ...props
}: React.ComponentProps<typeof motion.div>) {
  return (
    <motion.div
      layout
      initial={{ opacity: 0, y: 24, scale: 0.96 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      exit={{ opacity: 0, y: -12, scale: 0.96 }}
      transition={{ type: 'spring', stiffness: 340, damping: 32, mass: 0.9 }}
      {...props}
    >
      {children}
    </motion.div>
  )
}

export interface AnimatedListProps extends React.HTMLAttributes<HTMLDivElement> {
  children: React.ReactNode
}

export function AnimatedList({ children, className, ...props }: AnimatedListProps) {
  return (
    <div className={cn('flex flex-col', className)} {...props}>
      <AnimatePresence initial={false}>{children}</AnimatePresence>
    </div>
  )
}
