import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DocsBody, DocsDescription, DocsPage, DocsTitle } from 'fumadocs-ui/layouts/docs/page'
import defaultMdxComponents, { createRelativeLink } from 'fumadocs-ui/mdx'
import type { Metadata } from 'next'
import { notFound } from 'next/navigation'
import { Children, isValidElement, type ComponentProps } from 'react'
import { TypeMagnifier } from '@/components/docs/type-magnifier'
import { Pager } from '@/components/docs/pager'
import { docsOgImageUrl } from '@/components/og/docs-og'
import { repositoryUrl, siteDescription, socialMetadata } from '@/lib/site'
import { source } from '@/lib/source'

interface Props {
  params: Promise<{ slug?: string[] }>
}

export function generateStaticParams() {
  return source.generateParams()
}

async function getPage({ params }: Props) {
  const { slug } = await params
  const page = source.getPage(slug)
  if (page === undefined) notFound()
  return page
}

export async function generateMetadata(props: Props): Promise<Metadata> {
  const page = await getPage(props)
  const description = page.data.description ?? siteDescription
  return {
    title: page.data.title,
    description,
    alternates: { canonical: page.url },
    ...socialMetadata({ title: page.data.title, description, path: page.url, image: docsOgImageUrl(page.slugs), type: 'article' }),
  }
}

/**
 * Whether the page's body already opens with its description (most pages are written that way: the frontmatter is the
 * first sentence). If so the page shows it once, as that paragraph; if not (the page opens with a heading or a
 * generated block) the description is shown under the title, so every page opens with a title and a line of text.
 * Read at build time from the source file.
 */
function opensWithDescription(path: string, description: string | undefined): 'paragraph' | 'lede' | 'none' {
  if (description === undefined || description === '') return 'none'
  const raw = readFileSync(join(process.cwd(), 'content/docs', path), 'utf8').replace(/^---\n[\s\S]*?\n---\n/, '')
  const first = (raw.trim().split(/\n\s*\n/)[0] ?? '').replace(/\s+/g, ' ')
  const key = description.replace(/\s+/g, ' ').slice(0, 40)
  if (!first.startsWith(key)) return 'none'
  // A short opening paragraph reads as the page's lede; a long one stays body text.
  return first.length <= 240 ? 'lede' : 'paragraph'
}

/**
 * A paragraph that is nothing but bold text is a label (for the list under it, when there is one). It is marked here
 * because CSS cannot tell it from a paragraph that merely begins with bold text.
 */
function Paragraph(props: ComponentProps<'p'>) {
  const only = Children.count(props.children) === 1 ? Children.toArray(props.children)[0] : undefined
  const label = isValidElement(only) && only.type === 'strong'
  return <p {...props} className={label ? [props.className, 'lx-label'].filter(Boolean).join(' ') : props.className} />
}

export default async function Page(props: Props) {
  const page = await getPage(props)
  const { data } = page
  const Content = data.body
  const opening = opensWithDescription(page.path, data.description)
  return (
    <DocsPage toc={data.toc} footer={{ enabled: false }}>
      <DocsTitle>{data.title}</DocsTitle>
      {/* The description is the page's first sentence (frontmatter, for search, social cards and llms.txt); it is shown
          once: as the body's own first paragraph when that already says it, otherwise here, under the title. */}
      {opening === 'none' && data.description ? (
        <DocsDescription className="lx-lede">{data.description}</DocsDescription>
      ) : null}
      <DocsBody className={[opening === 'lede' ? 'lx-lede-first' : '', page.path === 'reference/errors.mdx' ? 'lx-stack-table' : ''].filter(Boolean).join(' ') || undefined}>
        {/* Links between pages are written as relative .mdx paths, so they also work on GitHub. */}
        <Content components={{ ...defaultMdxComponents, TypeMagnifier, p: Paragraph, a: createRelativeLink(source, page) }} />
      </DocsBody>
      <a
        className="lx-edit"
        href={`${repositoryUrl}/edit/main/site/content/docs/${page.path}`}
        rel="noreferrer noopener"
        target="_blank"
      >
        <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden focusable="false">
          <path d="M2.5 13.5h3L13 6a2.1 2.1 0 0 0-3-3L2.5 10.5v3Z" />
          <path d="m8.6 4.4 3 3" />
        </svg>
        Edit this page on GitHub
      </a>
      <Pager url={page.url} />
      <p className="lx-licence">
        Lullaby is open source under <span className="whitespace-nowrap">Apache-2.0.</span>{' '}
        <a href={repositoryUrl}>Source on GitHub</a>.
      </p>
    </DocsPage>
  )
}
