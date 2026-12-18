import type { Tone } from '@/components/ui'

export const SIGMA_TONE: Record<string, Tone> = { draft: 'gray', pending_review: 'yellow', approved: 'blue', promoted: 'green', rejected: 'red' }

export const MISSION_TONE: Record<string, Tone> = { running: 'blue', completed: 'green', exhausted: 'yellow', aborted: 'gray', error: 'red' }
