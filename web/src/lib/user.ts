'use client'
import { createContext, useContext } from 'react'
import type { User } from './types'

export const UserCtx = createContext<User | null>(null)
export const useUser = () => useContext(UserCtx)
