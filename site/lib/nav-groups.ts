import type { Node } from 'fumadocs-core/page-tree'

/** One group of the docs sidebar, as the top navigation shows it. */
export type NavGroup = {
  title: string
  /** The group's first page: the heading links here. */
  href: string
  pages: { title: string; href: string }[]
}

/** How many pages of each group the mega menu lists. */
export const pagesPerGroup = 3

/**
 * The docs groups, read from the page tree: the root meta.json (`site/content/docs/meta.json`) draws a separator before
 * each group, so a group is a separator and the pages up to the next one. The tree is already in the sidebar's order.
 * It takes the tree as an argument, so a test can pass a small one (`nav-groups.test.ts`).
 */
export function navGroups(nodes: Node[], perGroup = pagesPerGroup): NavGroup[] {
  const groups: { title: string; pages: { title: string; href: string }[] }[] = []
  for (const node of nodes) {
    if (node.type === 'separator') {
      if (typeof node.name === 'string' && node.name) groups.push({ title: node.name, pages: [] })
    } else if (node.type === 'page' && typeof node.name === 'string') {
      groups.at(-1)?.pages.push({ title: node.name, href: node.url })
    }
  }
  return groups.flatMap((group) => {
    const first = group.pages[0]
    return first ? [{ title: group.title, href: first.href, pages: group.pages.slice(0, perGroup) }] : []
  })
}
