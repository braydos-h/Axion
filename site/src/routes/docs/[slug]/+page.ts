import { error } from '@sveltejs/kit';
import { guides, type GuideRecord } from '#lib/content/guides';
import type { PageLoad } from './$types';

const guideModules = import.meta.glob('/src/lib/content/generated/guides/*.json');

export function entries() {
  return guides.map((guide) => ({ slug: guide.slug }));
}

export const load: PageLoad = async ({ params }) => {
  const importer = guideModules[`/src/lib/content/generated/guides/${params.slug}.json`];
  if (!importer) {
    throw error(404, 'Guide not found');
  }
  const module = (await importer()) as { default: GuideRecord };
  return { guide: module.default };
};
