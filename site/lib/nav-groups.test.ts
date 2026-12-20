import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Node } from 'fumadocs-core/page-tree'
import { navGroups } from './nav-groups.ts'

const page = (name: string, url: string): Node => ({ type: 'page', name, url })
const separator = (name: string): Node => ({ type: 'separator', name })

const tree: Node[] = [
  page('Introduction', '/docs'),
  separator('Start'),
  page('Quick start', '/docs/start/quick'),
  page('Install', '/docs/start/install'),
  separator('Design system'),
  page('Overview', '/docs/design'),
  page('Tokens', '/docs/design/tokens'),
  page('Type', '/docs/design/type'),
  page('Space', '/docs/design/space'),
  separator('Empty'),
]

test('one group per separator, in order, and a group with no pages is left out', () => {
  assert.deepEqual(
    navGroups(tree).map((group) => group.title),
    ['Start', 'Design system'],
  )
})

test('a group heading links to its first page', () => {
  assert.deepEqual(
    navGroups(tree).map((group) => group.href),
    ['/docs/start/quick', '/docs/design'],
  )
})

test('each group lists at most the first few pages', () => {
  const [start, design] = navGroups(tree)
  assert.equal(start?.pages.length, 2)
  assert.deepEqual(
    design?.pages.map((p) => p.title),
    ['Overview', 'Tokens', 'Type'],
  )
  assert.equal(navGroups(tree, 1)[1]?.pages.length, 1)
})

test('pages before the first separator belong to no group', () => {
  assert.ok(navGroups(tree).every((group) => !group.pages.some((p) => p.title === 'Introduction')))
})
