/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'
import { promisify } from 'node:util'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

const dnsLookup = promisify(dns.lookup)

function isPrivateOrLocalIp (ip: string): boolean {
  const normalized = ip.trim().toLowerCase()

  if (normalized.includes('.')) {
    if (normalized.startsWith('::ffff:')) {
      const parts = normalized.split(':')
      const lastPart = parts[parts.length - 1]
      if (lastPart.includes('.')) {
        return isPrivateOrLocalIp(lastPart)
      }
    }

    const parts = normalized.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true
    }
    const [p0, p1] = parts
    if (p0 === 127) return true
    if (p0 === 10) return true
    if (p0 === 100 && p1 >= 64 && p1 <= 127) return true
    if (p0 === 169 && p1 === 254) return true
    if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
    if (p0 === 192 && p1 === 168) return true
    if (p0 === 0) return true
    if (p0 >= 224) return true

    return false
  }

  if (normalized.includes(':')) {
    if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1') return true
    if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0') return true
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) return true
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true

    return false
  }

  return true
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsed = new URL(urlStr)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false
    }

    const hostname = parsed.hostname
    if (!hostname) {
      return false
    }

    const addresses = await dnsLookup(hostname, { all: true })
    if (!addresses || addresses.length === 0) {
      return false
    }

    for (const { address } of addresses) {
      if (isPrivateOrLocalIp(address)) {
        return false
      }
    }

    return true
  } catch {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (!(await isSafeUrl(url))) {
          next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
