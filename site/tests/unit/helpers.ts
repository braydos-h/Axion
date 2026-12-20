import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
export const siteRoot = path.resolve(here, '../..');

export interface ManifestGuide {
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

export interface GuidesManifest {
  guides: ManifestGuide[];
  groups: Array<{ id: string; label: string; description: string }>;
}

export const guidesManifest = JSON.parse(
  fs.readFileSync(path.join(siteRoot, 'src/lib/content/generated/guides-manifest.json'), 'utf8')
) as GuidesManifest;
