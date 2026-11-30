# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.1] - Unreleased

### Added
- **Donation Links**: Added an optional PayPal donation link to the version badge and README.
- **Password Reset and Email Verification Pages**: `/forgot-password`, `/reset-password/:token` and `/verify-email/:token` now exist in the frontend, so the links sent by email no longer land on a 404 card page. The login page links to the forgot-password form, and a new `/account` page provides a change-password form and email verification status with a resend action. Opening a verification link more than once now reports the address as already verified instead of an error. Resolves #59.

### Fixed
- **Consistent Email Validation**: Admin setup and manual user creation now use the same email validator as login, invitations and password reset, so an address can no longer be accepted at account creation and then rejected at login. Localhost addresses remain allowed for development. Fixes #36.
- **Preview Font Actually Ships**: The bundled Atkinson Hyperlegible files were saved GitHub HTML pages rather than fonts, so the preview image silently fell back to a default font. They are now the real TTFs from the Braille Institute release, with the SIL OFL 1.1 licence alongside them, and the Docker image copies them into fontconfig's TrueType directory. Resolves #66.
- **Authentication Route Handling**: Password reset and email verification routes no longer trigger public-card fetches; password-reset errors and account password-change confirmations are shown in dialogs. Account actions wait for CSRF protection to be ready before submitting.
- **Docker Startup**: The production image includes the shared email validation module required by the server.

## [0.8.0] - 2026-11-21

### Added
- **Matrix Contact Details**: Matrix added as a contact detail and social icon, using the official Matrix logo
- **Official Brand Logos**: Social icons use official brand logos
- **Trust Proxy Setting**: `TRUST_PROXY` controls how many reverse proxy hops sit in front of Swiish, so rate limits key on the visitor's IP. Defaults to `1`, as before. Addresses #71.
- **Upload Sweep**: Uploads no longer referenced by any card or organisation setting are removed daily once they are older than 24 hours. Set `UPLOAD_SWEEP_DRY_RUN=true` to log what would be removed without deleting. Addresses #72.
- **Own Card Endpoint**: `GET /api/my/cards/:slug` returns the signed-in user's own card

### Changed
- **Licensing**: Ship the complete, verbatim AGPL-3.0 text in `LICENSE.md` with a trade name exception notice linking to `TRADEMARKS.md`, replacing the abbreviated license file
- **Invitations Without SMTP**: When SMTP isn't configured, an invitation is recorded as `pending` rather than `sent`, and the create response includes the invitation link so it can be shared manually. Retry is available once SMTP is configured.
- **Slug Rules for New Cards**: A new card is rejected if its slug is reserved (app routes such as `login`, `settings`, `users`) or is exactly 7 letters and numbers (it would collide with short codes), or if another user's card already uses the slug. Existing cards are not affected. Addresses #58.
- **Customisation Locks Exposed**: The public settings response includes the organisation's `allow_*_customisation` locks, so members see which parts of their card they can edit

### Fixed
- **Invitation Link Shown When No Email Is Sent**: When SMTP isn't configured, the invite dialog shows the invitation link with a copy button instead of closing, and pending invitations in the list have a Copy link action. The link is returned once by the API and was previously never displayed.
- **Editor Loads Your Own Card**: The card editor loads your own card through a user-scoped route. Previously it used the public slug route, which could return another user's card when two users shared a slug, and saving then overwrote that card. Resolves #57.
- **Card Owner Preserved on Re-save**: Re-saving another user's card (for example after an image upload) no longer reassigns it to the owner's account. From PR #54.
- **Login Rate Limit Counts Failures Only**: Successful sign-ins no longer use up the login attempts, so people sharing an IP don't lock each other out. Resolves #70.
- **Member Editor Respects Locks**: Members see the organisation's customisation locks, so edits the server would discard are no longer offered. Resolves #64.
- **Service Worker Navigation**: Navigations fetch the requested page instead of the raw `/index.html`, so the CSP nonce matches and inline scripts are no longer blocked. The cache name is bumped so installed workers update. Resolves #65.
- **Short Codes Without Look-Alike Characters**: New short codes are generated without `0 O o 1 l I`, which can't be told apart in most fonts, so a code read off a printed card or QR caption can be typed back. Existing codes keep working; lookups still accept any 7-character alphanumeric code. Resolves #76.
- **Login Page Session Awareness**: Redirect already-authenticated users from the login page to the dashboard by checking for an active session on mount, decoupling the session check from the card-list fetch so a transient `/api/admin/cards` failure no longer lands a logged-in user on the login form. Also fixed the friendly "Please enter a valid email address" validation message (express-validator v7 renamed `param` to `path`). Resolves #37.

### Technical
- **No Database Migration**: `TRUST_PROXY` and `UPLOAD_SWEEP_DRY_RUN` are optional environment variables; existing deployments need no configuration changes

## [0.7.0] - 2026-09-11

### Added
- **Social Media Previews**: Server-generated preview images for shared cards (`/{slug}/preview.png`) with theme-aware rendering, embedded fonts in the Docker image, Open Graph / Twitter Card meta tag injection (including `og:url`), timestamp cache-busting, and a caching layer with atomic writes, size-limit enforcement and invalidation. Respects `blockRobots` and interaction privacy settings.
- **Custom Link Icons**: Upload a custom image icon for each custom link in the card editor, in addition to the built-in icon set
- **Send Your Details Controls**: Per-card toggles to enable/disable the "Send your details" CTA and each of its channels (WhatsApp, email, drop call), with a new organisation-level `allow_send_details_customisation` lock (mirrors the existing privacy customisation lock). Resolves #30.

### Fixed
- **Admin Card Access Hardened**: Validate user IDs as UUIDs, enforce organisation match via subqueries on admin card fetch/delete, and apply the rate limiter before authentication on admin card routes
- **Meta Tag Escaping**: Escape `og:url`, `og:image` and `twitter:image` values to prevent XSS; fixed duplicate `<title>` tag injection
- **Preview Routing & Cache**: Fixed route ordering for `preview.png`, preserved short-code case in lookups, improved cache invalidation to prevent stale content, and clean up only old cache files at startup instead of deleting all
- **Link Icon Resilience**: Fall back to the built-in icon when a custom link icon fails to load; strip custom link icons when the organisation blocks image uploads

### Changed
- **Link Icon Uploads**: Oversized link icons are downscaled to 256px (animated GIFs flattened) to keep public pages fast; icon URLs are sanitised server-side
- **Docker**: Fonts embedded in the image and fontconfig configured for preview text rendering; `/app/uploads` now also stores link icons

### Technical
- **Dependency Updates**: Bumped `nodemailer` to ^10.0.3 and `sharp` to ^0.35.4; minimum Node.js is now 20.9.0 (added `engines` to package.json, updated README)

## [0.6.0] - 2026-01-26

### Added
- **Invitation System**: Completed invitation acceptance flow for user registration
- **Invitation Management**: Admin can now manage invitations (create, view, revoke)
- **Audit Logging**: Added audit log table and helper function for tracking system events
- **Foreign Key Constraints**: Enabled foreign key constraints in database migrations for data integrity

### Fixed
- **User Creation Validation**: Prevent user creation when an active invitation already exists

### Changed
- **Card Layout**: Switched user cards to column layout for better readability
- **Card Styling**: Adjusted card height and border radii for improved aesthetics

### Technical
- **Node.js Upgrade**: Updated Docker base image from `node:18-alpine` to `node:22-alpine`
- **Dependency Optimization**: Moved `react-scripts` from production to dev dependencies
- **Documentation**: Added CONTRIBUTING.md with contribution guidelines

## [0.5.1] - 2026-01-22

### Fixed
- **Setup Route Access**: Fixed missing `/setup` route that was causing 404 errors on fresh installations when not in demo mode

## [0.5.0] - 2026-01-22

### Added
- **Demo Mode**: Enable a demo experience with seeded data, automatic hourly resets, and an always-visible banner across all views

### Changed
- **Admin UI Refinements**: Updated spacing, border radius, theme colors, margins, and restored interface access controls for a more consistent admin experience
- **Admin View Rendering**: Consolidated admin view rendering logic into a dedicated function for better maintainability

## [0.4.2] - 2026-01-21

### Added
- **Docker Publishing**: Added GitHub Actions workflow for automated Docker image building and publishing to Docker Hub
- **Multi-Platform Docker Builds**: Added support for building Docker images for multiple architectures (AMD64 and ARM64)
- **Docker Hub Integration**: Enhanced Docker image tagging with version numbers and latest tags, plus automated Docker Hub description updates

### Technical
- GitHub Actions workflow configured for release triggers and manual dispatch
- QEMU and Docker Buildx setup for cross-platform builds
- Docker login using GitHub secrets for secure publishing

## [0.4.1] - 2026-01-20

### Performance
- **Database Indexes**: Added performance indexes on frequently queried columns to improve query speed

## [0.4.0] - 2026-01-18

### Added
- **Git Branch Detection**: Implemented automatic detection of the current Git branch during build and start processes.
- **Version Badge Enhancements**: The version badge now displays the active branch name when running on non-release branches (e.g., feature branches), with a distinct amber styling and informative tooltips.
- **Save Button Feedback**: Added visual feedback to the card editor save button, including a loading spinner during the save process and a success checkmark upon completion.
- **Assets**: Added `Swiish_Logo_DarkBg.svg` graphic for use in documentation and dark-themed environments.

### Changed
- **Build Process**: Integrated `capture-git-info` script into `prestart` and `prebuild` hooks to ensure version information is always up-to-date.
- **Docker Optimization**: Updated Dockerfile to include Git for branch detection and configured it to handle "dubious ownership" issues in containerized environments.
- **Editor Performance**: Refactored sortable link components in the editor for better performance and cleaner code structure.
- **User Experience**: Added a minimum delay to the save operation to ensure visual feedback is visible to the user even on fast connections.
- **Documentation**: Comprehensive README.md rewrite, significantly shortening the content while retaining all essential information and adding project badges and logo.

### Technical
- New `scripts/capture-git-info.js` utility for build-time metadata extraction.
- Improved Docker build stage to properly handle Git metadata while keeping the final image lean.

## [0.3.1] - 2026-01-07

### Security
- Upgraded `multer` from v1.4.5 to v2.0.1 to resolve a Denial of Service (DoS) vulnerability.

## [0.3.0] - 2026-01-05

### Fixed
- Added graceful shutdown handler to properly close database connection on server shutdown, preventing file lock issues on Windows when deleting cards.db
- Fixed profile picture not displaying in card preview when editing - avatar container was collapsing due to flex layout, added `min-h-32 flex-shrink-0` to prevent height collapse

### Changed
- Version badge now shows blue border when code is ahead of latest GitHub release (instead of red)
- Version comparison now follows SemVer precedence rules, properly handling pre-release versions (e.g., `0.2.2-dev` vs `0.2.1`)
- QR code share view completely redesigned with full-screen layout for better visibility
- QR code now displays at 90% width at the top of the screen (previously constrained to small modal)
- Share controls (Link only/Full details toggle and Close button) moved to bottom of screen
- Replaced "Share Card" heading with card name, company, and short URL display
- QR view now uses conditional rendering instead of overlay - completely replaces card view when active (fixes mobile scrolling issues and background bleed-through)
- Removed backdrop blur from QR view for cleaner appearance
- Desktop QR view uses minimum height container instead of full screen for better layout
- Logo positioning fixed in both QR and card views to consistently appear at bottom of screen
- Desktop spacing optimized: QR/details at top, controls/logo at bottom with minimal padding between
- Setup page footer styling updated: removed border, increased top padding, removed bottom padding

## [0.2.2] - 2026-01-03

### Security
- **Fixed critical path injection vulnerability**: Added `validateFilePath()` function to prevent path traversal attacks in file upload handler. All file deletion operations now validate paths to ensure they remain within the uploads directory.
- **Fixed biased cryptographic random number generation**: Updated `generateShortCode()` function to use rejection sampling instead of modulo operation, ensuring uniform distribution of short code characters and eliminating bias.
- **Fixed polynomial ReDoS vulnerability**: Refactored organization slug generation to use separate `replace()` calls instead of regex alternation pattern, preventing potential denial-of-service attacks from crafted input with many dashes.
- **Fixed case-insensitive script tag filtering**: Updated CSP nonce injection regex to be case-insensitive (`/gi` flag), ensuring all script tag variants (`<SCRIPT>`, `<Script>`, etc.) receive nonce attributes for proper Content Security Policy enforcement.
- **Added comprehensive rate limiting**: Implemented rate limiting on 23 routes that were previously unprotected:
  - Added `publicReadLimiter` (300 requests per 15 minutes) for public read endpoints
  - Added `cardReadLimiter` (200 requests per 15 minutes) for card read endpoints
  - Applied rate limiting to all card endpoints, invitation endpoints, email verification, manifest/icon endpoints, QR endpoints, and SPA fallback route

### Technical
- All code scanning alerts resolved (30 total: 4 path injection, 1 biased random, 1 ReDoS, 1 bad tag filter, 23 missing rate limiting)
- Security improvements maintain backward compatibility
- Rate limiting configured with appropriate limits for different endpoint types

## [0.2.1] - 2025-12-28

### Fixed
- Version badge now correctly displays version from package.json
- Docker deployment fixed: database.json and migrations/ now included in Docker image

### Changed
- Version management: APP_VERSION now automatically reads from package.json, eliminating need to update version in multiple places

## [0.2.0] - 2025-12-28

### Breaking Changes
- **Color system migration**: All existing theme colors with Tailwind gradients will be automatically converted to hex on load. Any custom Tailwind classes (gradient, button, link, text) stored in the database will be replaced with inline styles. Users upgrading may need to re-select colors if they had custom shades other than 600.

### Added
- Database migration system using `db-migrate` for schema management
- `database.json` configuration file for migration settings
- `migrations/` directory with initial schema migration
- `npm run migrate` script for manual migration execution
- Automatic migration execution on server startup

### Fixed
- Sand texture now only appears on main background, not on Preview box in settings page desktop mode

### Changed
- Database schema initialization refactored from hardcoded `db.serialize()` blocks to migration-based system
- Schema creation now uses proper migration files instead of inline SQL in `server.js`
- Data migration (short code backfill) separated from schema initialization
- Server now runs migrations automatically before starting, ensuring database is up-to-date
- Swiish logo positioning aligned across admin/people, settings, and card edit pages - now uses fixed positioning to align vertically with version badge
- Login page improvements: removed horizontal line above logo, adjusted logo margins to match box spacing, changed heading from "Admin Access" to "Login"
- **Color system completely refactored to hex-only architecture**: Removed all Tailwind class generation complexity, simplified color data structure to use inline styles exclusively. Both "Standard Colors" and "Custom Colours" modes now use hex values internally. Removed shade selector, always auto-generate complementary secondary colors for standard colors, allow manual secondary color selection for custom colours. UI simplified with cleaner labels and better preview examples showing text, links, buttons, and gradient effects.

### Technical
- All CREATE TABLE and CREATE INDEX statements now use `IF NOT EXISTS` for safe, idempotent migrations
- Migration system is compatible with Docker deployments and persistent volumes
- Existing databases are safely migrated without data loss

## [0.1.2] - 2025-12-27

### Fixed
- Phone country selector flag icons now display correctly (was showing broken images)
- View button on admin page now has proper contrast (changed to match edit button styling)
- Content Security Policy updated to allow GitHub API calls for version checking

### Added
- Automatic design token annotation system - adds `data-theme-*` attributes to all elements for easier theming in Chrome DevTools
- Version badge hover indicators - green border on hover when up-to-date, red border when update available
- Country flag icons support via `country-flag-icons` package

### Changed
- Version badge styling improved with colored hover borders for better visual feedback

## [0.1.1] - 2025-12-24

### Fixed
- Service worker registration logic improved for better production build detection
- Icon generation now uses correct organization's theme colors instead of default organization
- SVG icon path updated to match actual Swiish_Logo_Device.svg file dimensions
- Horizontal scroll overflow issue fixed with CSS updates

### Changed
- PWA manifest icons updated to use SVG files from `/graphics/` directory
- Manifest and icon endpoints now support short codes (case-sensitive lookup)
- Improved responsive design for admin dashboard buttons (mobile-friendly sizing)
- Enhanced PWA install functionality with better error handling and browser-specific instructions

### Added
- Version badge component that displays current version and checks GitHub for updates
- Better error messages for PWA installation failures
- Manual installation instructions for different browsers when auto-install isn't available

### Removed
- Debug console.log statements from PWA manifest loading code

## [0.1.0] - 2025-12-20

### Added
- Initial release of Swiish
- Digital business card creation and management
- QR code generation (simple URL and vCard formats)
- Progressive Web App (PWA) support with offline capabilities
- Admin dashboard for card management
- Privacy controls (require interaction, obfuscation, block robots)
- Theme customization (pre-built Tailwind themes and custom hex colors)
- File upload support for avatars and banner images
- Dark mode support (automatic and manual toggle)
- Responsive design for desktop, tablet, and mobile
- Docker support with docker-compose for easy deployment
- JWT-based authentication
- CSRF protection
- Rate limiting
- Input validation and sanitization
- Security headers via Helmet
- SQLite database for data storage

### Security
- JWT-based authentication with httpOnly cookies
- XSS protection with DOMPurify
- CSRF token validation
- Rate limiting on sensitive endpoints
- Secure file upload validation (MIME type checking)
- Security headers via Helmet middleware
- Input validation and sanitization

