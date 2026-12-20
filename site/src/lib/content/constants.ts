import repoMeta from '#lib/content/generated/repo.json';

export const CONTRIBUTING_URL: string = repoMeta.links.contributing;
export const LICENSE_URL: string = repoMeta.links.license;
export const SECURITY_URL: string = repoMeta.links.security;
export const RELEASES_URL: string = repoMeta.links.releases;
export const REPOSITORY_URL: string = repoMeta.links.repository;
export const FIXTURES_URL: string = repoMeta.links.fixtures;

export const DEMO_COMMAND = './axion demo';

export const SOURCE_BUILD_COMMANDS = `git clone https://github.com/braydos-h/Axion.git
cd Axion
cargo build --release --locked
./target/release/axion demo`;

export const SOURCE_INSPECT_COMMAND =
  './target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve';
