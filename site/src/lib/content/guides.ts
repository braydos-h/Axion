import manifest from '#lib/content/generated/guides-manifest.json';
import repoMeta from '#lib/content/generated/repo.json';
import { href } from '#lib/config/site';

export interface GuideGroup {
  id: string;
  label: string;
  description: string;
}

export interface GuideMeta {
  slug: string;
  file: string;
  title: string;
  navLabel: string;
  group: string;
  order: number;
  description: string;
  headingCount: number;
  topHeadings: string[];
  sourceUrl: string;
  wordCount: number;
}

export interface GuideTocItem {
  id: string;
  text: string;
  level: number;
}

export interface GuideRecord extends GuideMeta {
  toc: GuideTocItem[];
  html: string;
}

export const guideGroups: GuideGroup[] = manifest.groups;
export const guides: GuideMeta[] = [...manifest.guides].sort((a, b) => a.order - b.order);
export const docsRevision = repoMeta.docsRevision;
export const docsReleaseMismatch = {
  differs: repoMeta.versionsDiffer,
  docsVersion: repoMeta.docsSourceVersion,
  releaseTag: repoMeta.latestStableTag,
  releaseDocsUrl: repoMeta.latestReleaseDocsUrl,
  sourceDocsUrl: repoMeta.docsRevision.docsUrl
};

export function getGuide(slug: string): GuideMeta | undefined {
  return guides.find((guide) => guide.slug === slug);
}

export function guidesInGroup(groupId: string): GuideMeta[] {
  return guides.filter((guide) => guide.group === groupId);
}

export function groupedGuides(): Array<{ group: GuideGroup; guides: GuideMeta[] }> {
  return guideGroups
    .map((group) => ({ group, guides: guidesInGroup(group.id) }))
    .filter((entry) => entry.guides.length > 0);
}

export function adjacentGuides(slug: string): { previous: GuideMeta | null; next: GuideMeta | null } {
  const index = guides.findIndex((guide) => guide.slug === slug);
  if (index === -1) return { previous: null, next: null };
  return {
    previous: index > 0 ? guides[index - 1] : null,
    next: index < guides.length - 1 ? guides[index + 1] : null
  };
}

export function guidePath(slug: string, fragment = ''): string {
  return href(`/docs/${slug}/${fragment ? `#${fragment}` : ''}`);
}

export function docsIndexPath(): string {
  return href('/docs/');
}
