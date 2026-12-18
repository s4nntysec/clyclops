/** @type {import('next').NextConfig} */
const nextConfig = {
  output: 'export', // static site -> web/out, embedded into the Go binary
  trailingSlash: true,
  images: { unoptimized: true },
  poweredByHeader: false,
}
export default nextConfig
