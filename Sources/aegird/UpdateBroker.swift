import Foundation
import Darwin
import CryptoKit
#if canImport(AegirCore)
import AegirCore
#endif

public struct UpdateCheckResult: Codable, Sendable {
    public var engineCurrent: String?
    public var engineLatest: String?
    public var updateAvailable: Bool
    public var lastCheck: String?
    public var models: [ModelRecord]

    public init(engineCurrent: String?, engineLatest: String?,
                updateAvailable: Bool, lastCheck: String?, models: [ModelRecord]) {
        self.engineCurrent = engineCurrent
        self.engineLatest = engineLatest
        self.updateAvailable = updateAvailable
        self.lastCheck = lastCheck
        self.models = models
    }
}

public struct UpdateEngineResult: Codable, Sendable {
    public var version: String
    public var previousVersion: String?
    public var bytes: Int
    public var sha256: String
    public var unpinned: Bool
    public var installedPath: String

    public init(version: String, previousVersion: String?, bytes: Int, sha256: String,
                unpinned: Bool, installedPath: String) {
        self.version = version
        self.previousVersion = previousVersion
        self.bytes = bytes
        self.sha256 = sha256
        self.unpinned = unpinned
        self.installedPath = installedPath
    }
}

public struct UpdateModelResult: Codable, Sendable {
    public var repo: String
    public var revision: String
    public var files: Int
    public var bytes: Int
    /// The DFlash2 draft auto-installed alongside the model, if any.
    public var draft: String?
    /// Why the draft was not auto-installed, if it should have been.
    public var draftError: String?

    public init(repo: String, revision: String, files: Int, bytes: Int,
                draft: String? = nil, draftError: String? = nil) {
        self.repo = repo
        self.revision = revision
        self.files = files
        self.bytes = bytes
        self.draft = draft
        self.draftError = draftError
    }
}

/// The update broker: checks GitHub for new engine releases, downloads and
/// verifies engine/model payloads into the staging area, and installs them.
/// Runs as root — the pf jail only applies to user _splash. All activity is
/// logged to broker.log (and audit.log for refusals / allowUnpinned).
public final class UpdateBroker: @unchecked Sendable {
    private let stateStore: StateStore
    private let logger: FileLogger

    private let githubAPI = "https://api.github.com/repos/incoai/splash"
    private let huggingFace = "https://huggingface.co"

    public init(stateStore: StateStore, logger: FileLogger) {
        self.stateStore = stateStore
        self.logger = logger
    }

    // MARK: - update.check

    public func checkForUpdates() throws -> JSONValue {
        logger.broker("update.check: fetching latest release from GitHub")
        let release = try fetchLatestRelease()
        let latest = normalizedVersion(release.tag)

        let current = stateStore.state.engineVersion
        var updateAvailable = false
        if let current = current {
            updateAvailable = Semver.lessThan(current, latest)
        }

        try stateStore.update {
            $0.lastUpdateCheck = iso8601Now()
            $0.latestKnownEngine = latest
        }
        let models = stateStore.state.models
        let lastCheck = stateStore.state.lastUpdateCheck

        logger.broker("update.check: current=\(current ?? "none") latest=\(latest) updateAvailable=\(updateAvailable)")
        return try jsonValue(UpdateCheckResult(engineCurrent: current,
                                               engineLatest: latest,
                                               updateAvailable: updateAvailable,
                                               lastCheck: lastCheck,
                                               models: models))
    }

    // MARK: - update.engine

    public func updateEngine(version requestedVersion: String?,
                             allowUnpinned: Bool) throws -> JSONValue {
        logger.broker("update.engine: requested=\(requestedVersion ?? "latest") allowUnpinned=\(allowUnpinned)")
        let previousVersion = stateStore.state.engineVersion

        // 1. Resolve the version (and the release metadata if we need it).
        let version: String
        var release: GitHubRelease?
        if let requested = requestedVersion, !requested.isEmpty {
            version = normalizedVersion(requested)
        } else {
            let latest = try fetchLatestRelease()
            release = latest
            version = normalizedVersion(latest.tag)
        }

        // 2. Check the root-owned manifest pin.
        let manifest = loadManifest()
        let pin = manifest.engines[version]
        if pin == nil && !allowUnpinned {
            logger.audit(peerUID: 0, cmd: "update.engine", ok: false,
                         detail: "refused unpinned version \(version)")
            throw AegirDaemonError.brokerError(
                "no sha256 pin for version \(version); refusing (use allowUnpinned to override, this is audit-logged)")
        }

        // 3. Resolve the download URL: the pin's URL wins; otherwise pick a
        //    .tar.gz asset from the GitHub release.
        let assetURL: String
        if let pinURL = pin?.url, !pinURL.isEmpty {
            assetURL = pinURL
        } else {
            let rel: GitHubRelease
            if let existing = release {
                rel = existing
            } else {
                rel = try fetchRelease(version: version)
            }
            assetURL = try pickAssetURL(from: rel)
        }

        // 4. Download to the staging area.
        let fm = FileManager.default
        try fm.createDirectory(atPath: AegirPaths.stagingDir, withIntermediateDirectories: true)
        chmod(AegirPaths.stagingDir, 0o700)
        chownRootWheel(AegirPaths.stagingDir)
        let archiveName = (assetURL as NSString).lastPathComponent
        let archivePath = (AegirPaths.stagingDir as NSString).appendingPathComponent(archiveName)
        guard let url = URL(string: assetURL) else {
            throw AegirDaemonError.brokerError("invalid asset URL: \(assetURL)")
        }
        logger.broker("update.engine: downloading \(assetURL) -> \(archivePath)")
        try httpDownload(url, to: URL(fileURLWithPath: archivePath))
        let archiveBytes = (try? fm.attributesOfItem(atPath: archivePath)[.size] as? Int) ?? 0

        // 5. Verify sha256 against the manifest pin.
        let computedSHA = try sha256Hex(ofFileAt: archivePath)
        if let pin = pin {
            guard computedSHA.lowercased() == pin.sha256.lowercased() else {
                throw AegirDaemonError.brokerError(
                    "sha256 mismatch for \(archiveName): manifest pins \(pin.sha256), downloaded \(computedSHA)")
            }
            logger.broker("update.engine: sha256 verified against manifest pin")
        } else {
            logger.broker("update.engine: WARNING allowing unpinned download; computed sha256 \(computedSHA)")
        }

        // 6. Extract into staging.
        let extractDir = (AegirPaths.stagingDir as NSString).appendingPathComponent("extract-\(version)")
        try? fm.removeItem(atPath: extractDir)
        try fm.createDirectory(atPath: extractDir, withIntermediateDirectories: true)
        let tar = ProcessUtils.run("/usr/bin/tar", ["-xzf", archivePath, "-C", extractDir])
        guard tar.exitCode == 0 else {
            throw AegirDaemonError.brokerError("tar -xzf failed: \(tar.errorOutput)")
        }

        // 7. Locate the splash binary inside the extracted tree.
        guard let binaryPath = findSplashBinary(in: extractDir) else {
            throw AegirDaemonError.brokerError("no 'splash' binary found in the extracted archive")
        }

        // 8. Install to /Library/Aegir/engines/splash/<version>/ (root:wheel 0755).
        try fm.createDirectory(atPath: AegirPaths.enginesDir, withIntermediateDirectories: true)
        chmod(AegirPaths.enginesDir, 0o755)
        chownRootWheel(AegirPaths.enginesDir)
        let installDir = (AegirPaths.enginesDir as NSString).appendingPathComponent(version)
        try fm.createDirectory(atPath: installDir, withIntermediateDirectories: true)
        chmod(installDir, 0o755)
        chownRootWheel(installDir)
        let installedPath = (installDir as NSString).appendingPathComponent("splash")
        try? fm.removeItem(atPath: installedPath)
        try fm.copyItem(atPath: binaryPath, toPath: installedPath)
        chmod(installedPath, 0o755)
        chownRootWheel(installedPath)
        logger.broker("update.engine: installed binary at \(installedPath)")

        // 9. Flip the `current` symlink atomically (temp symlink + rename).
        try flipCurrentSymlink(to: version)
        logger.broker("update.engine: current symlink now points at \(version)")

        // 10. Persist the new engine version.
        try stateStore.update { $0.engineVersion = version }

        // 11. If allowUnpinned was used, record the computed sha256 + URL in
        //     the manifest so the next run is pinned — and audit-log loudly.
        if pin == nil {
            var updated = manifest
            updated.engines[version] = EnginePin(sha256: computedSHA, url: assetURL)
            try saveManifest(updated)
            logger.audit(peerUID: 0, cmd: "update.engine", ok: true,
                         detail: "ALLOWUNPINNED used for \(version); recorded sha256 \(computedSHA) from \(assetURL) in manifest")
            logger.broker("update.engine: ALLOWUNPINNED — recorded new manifest pin sha256=\(computedSHA) url=\(assetURL)")
        }

        // 12. Clean up staging.
        try? fm.removeItem(atPath: extractDir)
        try? fm.removeItem(atPath: archivePath)

        logger.broker("update.engine: version \(version) installed successfully")
        return try jsonValue(UpdateEngineResult(version: version,
                                                previousVersion: previousVersion,
                                                bytes: archiveBytes,
                                                sha256: computedSHA,
                                                unpinned: pin == nil,
                                                installedPath: installedPath))
    }

    // MARK: - update.model

    public func updateModel(repo: String, revision requestedRevision: String?,
                            includeDraft: Bool = true) throws -> JSONValue {
        try validateRepo(repo)
        let revision = (requestedRevision?.isEmpty == false) ? requestedRevision! : "main"
        logger.broker("update.model: repo=\(repo) revision=\(revision)")

        // Resolve the revision to a commit sha up front: the model store is
        // laid out as a standard Hugging Face hub cache
        // (models--owner--repo/refs/<revision> + snapshots/<commit>/...) so
        // that `splash serve --offline` can resolve the model from the locked
        // store without any network access.
        let commit = try resolveCommit(repo: repo, revision: revision)
        let cacheName = "models--" + repo.replacingOccurrences(of: "/", with: "--")

        // 1. List the files via the HF API.
        guard let treeURL = URL(string: "\(huggingFace)/api/models/\(repo)/tree/\(revision)?recursive=true") else {
            throw AegirDaemonError.brokerError("invalid revision for URL: \(revision)")
        }
        let json = try httpGetJSON(treeURL)
        guard let entries = json as? [[String: Any]] else {
            throw AegirDaemonError.brokerError("unexpected HF tree payload for \(repo)@\(revision)")
        }

        struct RemoteFile {
            var path: String
            var size: Int?
            var lfsOID: String?
        }
        var files: [RemoteFile] = []
        for entry in entries {
            guard let type = entry["type"] as? String, type == "file",
                  let path = entry["path"] as? String else { continue }
            guard isSafeRelativePath(path) else {
                throw AegirDaemonError.brokerError("unsafe path in repo listing: \(path)")
            }
            let size = (entry["size"] as? NSNumber)?.intValue
            var lfsOID: String?
            if let lfs = entry["lfs"] as? [String: Any] {
                lfsOID = lfs["oid"] as? String
            }
            files.append(RemoteFile(path: path, size: size, lfsOID: lfsOID))
        }
        guard !files.isEmpty else {
            throw AegirDaemonError.brokerError("no files listed for \(repo)@\(revision)")
        }

        // 2. Download each file into the staging snapshot, verifying size
        //    and sha256.
        let fm = FileManager.default
        let stagingRoot = (AegirPaths.stagingDir as NSString).appendingPathComponent(cacheName)
        let snapshotDir = (stagingRoot as NSString).appendingPathComponent("snapshots/\(commit)")
        try? fm.removeItem(atPath: stagingRoot)
        var totalBytes = 0
        for file in files {
            let destPath = (snapshotDir as NSString).appendingPathComponent(file.path)
            try fm.createDirectory(atPath: (destPath as NSString).deletingLastPathComponent,
                                   withIntermediateDirectories: true)
            guard let url = URL(string: "\(huggingFace)/\(repo)/resolve/\(revision)/\(file.path)") else {
                throw AegirDaemonError.brokerError("invalid download URL for \(file.path)")
            }
            logger.broker("update.model: downloading \(file.path)")
            try httpDownload(url, to: URL(fileURLWithPath: destPath))

            let attrs = try fm.attributesOfItem(atPath: destPath)
            let actualSize = (attrs[.size] as? NSNumber)?.intValue ?? 0
            if let expected = file.size, expected != actualSize {
                throw AegirDaemonError.brokerError(
                    "size mismatch for \(file.path): expected \(expected) bytes, got \(actualSize)")
            }
            if let oid = file.lfsOID {
                let computed = try sha256Hex(ofFileAt: destPath)
                guard computed.lowercased() == oid.lowercased() else {
                    throw AegirDaemonError.brokerError(
                        "sha256 mismatch for \(file.path): expected \(oid), got \(computed)")
                }
            }
            totalBytes += actualSize
        }
        logger.broker("update.model: downloaded \(files.count) files (\(totalBytes) bytes), all verified")

        // 2b. Record the branch -> commit ref so offline resolution works.
        //     (Skip when the revision already is the commit sha.)
        if revision != commit,
           revision.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "." }) {
            let refsDir = (stagingRoot as NSString).appendingPathComponent("refs")
            try fm.createDirectory(atPath: refsDir, withIntermediateDirectories: true)
            let refFile = (refsDir as NSString).appendingPathComponent(revision)
            try (commit + "\n").write(toFile: refFile, atomically: true, encoding: .utf8)
        }

        // 3. chown -R _splash:admin (numeric ids), dirs 0750 / files 0640.
        guard let pw = getpwnam(AegirPaths.serviceUser), let gr = getgrnam("admin") else {
            throw AegirDaemonError.brokerError(
                "service user '\(AegirPaths.serviceUser)' or group 'admin' not found")
        }
        let uid = pw.pointee.pw_uid
        let gid = gr.pointee.gr_gid
        let chownResult = ProcessUtils.run("/usr/sbin/chown", ["-R", "\(uid):\(gid)", stagingRoot])
        guard chownResult.exitCode == 0 else {
            throw AegirDaemonError.brokerError("chown -R failed: \(chownResult.errorOutput)")
        }
        // Modes follow the jail state: while jailed the store gets no
        // group/other bits at all (sudo required to read); unjailed the
        // admin group may read.
        let modes = AegirUtil.modelStoreModes(jailed: stateStore.state.jailOn)
        applyPermissions(root: stagingRoot, dirMode: mode_t(modes.dir), fileMode: mode_t(modes.file))

        // 4. Move into the model store at /var/db/aegir/models/<cacheName>/.
        try fm.createDirectory(atPath: AegirPaths.modelsDir, withIntermediateDirectories: true)
        chmod(AegirPaths.modelsDir, mode_t(modes.dir))
        chown(AegirPaths.modelsDir, uid, gid)
        let destRoot = (AegirPaths.modelsDir as NSString).appendingPathComponent(cacheName)
        try? fm.removeItem(atPath: destRoot)
        try fm.moveItem(atPath: stagingRoot, toPath: destRoot)

        // 5. Upsert the ModelRecord in state.
        let record = ModelRecord(repo: repo, revision: revision, commit: commit,
                                 sizeBytes: totalBytes, fileCount: files.count,
                                 installedAt: iso8601Now())
        try stateStore.update { state in
            if let index = state.models.firstIndex(where: { $0.repo == repo }) {
                state.models[index] = record
            } else {
                state.models.append(record)
            }
        }

        logger.broker("update.model: installed \(repo)@\(revision) — \(files.count) files, \(totalBytes) bytes")

        // 6. Auto-install the DFlash2 draft this family needs for
        //    speculative decoding (drafts are small). Skipped when disabled,
        //    when the family is unknown, when the draft is already installed,
        //    or when the Hub has no such repo. A draft failure never fails
        //    the main install — it is reported in the response instead.
        var draftInstalled: String?
        var draftError: String?
        if includeDraft,
           let draft = DraftModels.knownDraft(forRepo: repo),
           draft.lowercased() != repo.lowercased() {
            let alreadyInstalled = stateStore.state.models.contains {
                $0.repo.lowercased() == draft.lowercased()
            }
            if alreadyInstalled {
                logger.broker("update.model: draft \(draft) already installed; skipping")
            } else if hubRepoExists(draft) {
                do {
                    _ = try updateModel(repo: draft, revision: nil, includeDraft: false)
                    draftInstalled = draft
                    logger.broker("update.model: auto-installed draft \(draft) for \(repo)")
                } catch {
                    draftError = "\(draft): \(error)"
                    logger.broker("update.model: WARNING draft \(draft) install failed: \(error)")
                }
            } else {
                logger.broker("update.model: Hub has no repo \(draft); skipping draft auto-install")
            }
        }

        return try jsonValue(UpdateModelResult(repo: repo, revision: revision,
                                               files: files.count, bytes: totalBytes,
                                               draft: draftInstalled,
                                               draftError: draftError))
    }

    // MARK: - GitHub helpers

    private struct GitHubRelease {
        var tag: String
        var assets: [(name: String, url: String)]
    }

    private func normalizedVersion(_ tag: String) -> String {
        tag.hasPrefix("v") ? String(tag.dropFirst()) : tag
    }

    private func fetchLatestRelease() throws -> GitHubRelease {
        guard let url = URL(string: "\(githubAPI)/releases/latest") else {
            throw AegirDaemonError.brokerError("bad GitHub API URL")
        }
        return try parseRelease(httpGetJSON(url))
    }

    /// Try the version as given, then with/without a "v" prefix (git tags
    /// often carry one).
    private func fetchRelease(version: String) throws -> GitHubRelease {
        var candidates = [version]
        if version.hasPrefix("v") {
            candidates.append(String(version.dropFirst()))
        } else {
            candidates.append("v\(version)")
        }
        var lastError: Error?
        for tag in candidates {
            guard let url = URL(string: "\(githubAPI)/releases/tags/\(tag)") else { continue }
            do {
                return try parseRelease(httpGetJSON(url))
            } catch {
                lastError = error
            }
        }
        throw lastError ?? AegirDaemonError.brokerError("release not found for version \(version)")
    }

    private func parseRelease(_ json: Any) throws -> GitHubRelease {
        guard let dict = json as? [String: Any],
              let tag = dict["tag_name"] as? String else {
            throw AegirDaemonError.brokerError("unexpected GitHub release payload")
        }
        var assets: [(name: String, url: String)] = []
        if let rawAssets = dict["assets"] as? [[String: Any]] {
            for asset in rawAssets {
                if let name = asset["name"] as? String,
                   let url = asset["browser_download_url"] as? String {
                    assets.append((name, url))
                }
            }
        }
        return GitHubRelease(tag: tag, assets: assets)
    }

    /// Pick the .tar.gz asset whose name mentions macos/darwin/arm64
    /// (prefer arm64); if ambiguous, the first .tar.gz.
    private func pickAssetURL(from release: GitHubRelease) throws -> String {
        let tarballs = release.assets.filter { $0.name.hasSuffix(".tar.gz") }
        guard !tarballs.isEmpty else {
            throw AegirDaemonError.brokerError("release \(release.tag) has no .tar.gz asset")
        }
        let arm64Mac = tarballs.filter { asset in
            let lower = asset.name.lowercased()
            return lower.contains("arm64") && (lower.contains("macos") || lower.contains("darwin"))
        }
        if let pick = arm64Mac.first { return pick.url }
        let macish = tarballs.filter { asset in
            let lower = asset.name.lowercased()
            return lower.contains("macos") || lower.contains("darwin") || lower.contains("arm64")
        }
        return (macish.first ?? tarballs.first)!.url
    }

    // MARK: - Manifest (root-owned pins)

    private func loadManifest() -> EngineManifest {
        guard let data = FileManager.default.contents(atPath: AegirPaths.manifest) else {
            return EngineManifest()
        }
        return (try? JSONDecoder().decode(EngineManifest.self, from: data)) ?? EngineManifest()
    }

    private func saveManifest(_ manifest: EngineManifest) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(manifest)
        let tmpPath = AegirPaths.manifest + ".tmp"
        try data.write(to: URL(fileURLWithPath: tmpPath))
        chmod(tmpPath, 0o644)
        chownRootWheel(tmpPath)
        guard rename(tmpPath, AegirPaths.manifest) == 0 else {
            throw AegirDaemonError.brokerError("could not write manifest: \(strerrorString(errno))")
        }
    }

    // MARK: - Install helpers

    private func findSplashBinary(in dir: String) -> String? {
        guard let enumerator = FileManager.default.enumerator(atPath: dir) else { return nil }
        for case let name as String in enumerator {
            guard (name as NSString).lastPathComponent == "splash" else { continue }
            let fullPath = (dir as NSString).appendingPathComponent(name)
            var isDirectory: ObjCBool = false
            if FileManager.default.fileExists(atPath: fullPath, isDirectory: &isDirectory),
               !isDirectory.boolValue {
                return fullPath
            }
        }
        return nil
    }

    /// Atomically repoint engines/splash/current at `version`:
    /// create a .current.tmp symlink, then rename() it over `current`.
    private func flipCurrentSymlink(to version: String) throws {
        let tmpPath = (AegirPaths.enginesDir as NSString).appendingPathComponent(".current.tmp")
        unlink(tmpPath)
        guard symlink(version, tmpPath) == 0 else {
            throw AegirDaemonError.brokerError("symlink() failed: \(strerrorString(errno))")
        }
        guard rename(tmpPath, AegirPaths.currentEngineSymlink) == 0 else {
            let message = strerrorString(errno)
            unlink(tmpPath)
            throw AegirDaemonError.brokerError("rename() over current symlink failed: \(message)")
        }
    }

    private func applyPermissions(root: String, dirMode: mode_t, fileMode: mode_t) {
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: root, isDirectory: &isDirectory) else { return }
        if isDirectory.boolValue {
            chmod(root, dirMode)
            guard let enumerator = fm.enumerator(atPath: root) else { return }
            for case let name as String in enumerator {
                let fullPath = (root as NSString).appendingPathComponent(name)
                var subIsDirectory: ObjCBool = false
                guard fm.fileExists(atPath: fullPath, isDirectory: &subIsDirectory) else { continue }
                chmod(fullPath, subIsDirectory.boolValue ? dirMode : fileMode)
            }
        } else {
            chmod(root, fileMode)
        }
    }

    /// True when the Hub has a repo with this exact name (used to verify a
    /// derived draft repo exists before auto-installing it).
    private func hubRepoExists(_ repo: String) -> Bool {
        guard let url = URL(string: "\(huggingFace)/api/models/\(repo)") else { return false }
        do {
            let (_, status) = try httpRequest(url: url, timeout: 30)
            return status == 200
        } catch {
            return false
        }
    }

    // MARK: - Validation

    /// repo must be `owner/name`: alnum plus - _ . only, no "..", no
    /// leading "/" (path-traversal rejection).
    private func validateRepo(_ repo: String) throws {
        guard !repo.isEmpty, !repo.hasPrefix("/"), !repo.contains("..") else {
            throw AegirDaemonError.badRequest("invalid repo name: '\(repo)'")
        }
        let allowed = CharacterSet(charactersIn:
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")
        let parts = repo.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else {
            throw AegirDaemonError.badRequest("invalid repo format: '\(repo)' (expected owner/name)")
        }
        for part in parts {
            guard !part.isEmpty,
                  part.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
                throw AegirDaemonError.badRequest(
                    "invalid repo name: '\(repo)' (allowed characters: alnum, -, _, .)")
            }
        }
    }

    private func isSafeRelativePath(_ path: String) -> Bool {
        !path.isEmpty && !path.hasPrefix("/") && !path.contains("..")
    }

    /// Resolve a branch/tag revision to its commit sha via the Hub API.
    /// A full 40-hex commit is returned as-is. The sha is needed for the
    /// hub-cache layout (snapshots/<commit>) that offline serving resolves.
    private func resolveCommit(repo: String, revision: String) throws -> String {
        if revision.count == 40, revision.allSatisfy({ $0.isHexDigit }) {
            return revision.lowercased()
        }
        guard let url = URL(string: "\(huggingFace)/api/models/\(repo)/revision/\(revision)") else {
            throw AegirDaemonError.brokerError("invalid revision for URL: \(revision)")
        }
        let json = try httpGetJSON(url)
        guard let dict = json as? [String: Any], let sha = dict["sha"] as? String, !sha.isEmpty else {
            throw AegirDaemonError.brokerError(
                "could not resolve a commit for \(repo)@\(revision) (Hub response had no sha)")
        }
        return sha
    }

    // MARK: - HTTP

    private func httpGetJSON(_ url: URL, timeout: TimeInterval = 60) throws -> Any {
        let (data, status) = try httpRequest(url: url, timeout: timeout)
        guard status == 200 else {
            throw AegirDaemonError.brokerError("GET \(url.absoluteString) returned HTTP \(status)")
        }
        do {
            return try JSONSerialization.jsonObject(with: data)
        } catch {
            throw AegirDaemonError.brokerError("invalid JSON from \(url.absoluteString): \(error)")
        }
    }

    private func httpRequest(url: URL, timeout: TimeInterval) throws -> (Data, Int) {
        let semaphore = DispatchSemaphore(value: 0)
        var responseData: Data?
        var responseStatus = 0
        var responseError: Error?

        var request = URLRequest(url: url)
        request.timeoutInterval = timeout
        request.setValue("aegird/\(AegirVersion)", forHTTPHeaderField: "User-Agent")

        let task = URLSession.shared.dataTask(with: request) { data, response, error in
            if let http = response as? HTTPURLResponse { responseStatus = http.statusCode }
            responseData = data
            responseError = error
            semaphore.signal()
        }
        task.resume()
        guard semaphore.wait(timeout: .now() + timeout + 30) == .success else {
            task.cancel()
            throw AegirDaemonError.brokerError("timeout requesting \(url.absoluteString)")
        }
        if let error = responseError {
            throw AegirDaemonError.brokerError(
                "request to \(url.absoluteString) failed: \(error.localizedDescription)")
        }
        guard let data = responseData else {
            throw AegirDaemonError.brokerError("empty response from \(url.absoluteString)")
        }
        return (data, responseStatus)
    }

    /// Download a URL to a local file. The temp file is moved inside the
    /// completion handler because URLSession deletes it when the handler
    /// returns.
    private func httpDownload(_ url: URL, to destination: URL) throws {
        let semaphore = DispatchSemaphore(value: 0)
        var responseError: Error?
        var responseStatus = 0

        var request = URLRequest(url: url)
        request.timeoutInterval = 600
        request.setValue("aegird/\(AegirVersion)", forHTTPHeaderField: "User-Agent")

        let fm = FileManager.default
        let task = URLSession.shared.downloadTask(with: request) { location, response, error in
            defer { semaphore.signal() }
            if let error = error { responseError = error; return }
            guard let http = response as? HTTPURLResponse else {
                responseError = AegirDaemonError.brokerError("no HTTP response from \(url.absoluteString)")
                return
            }
            responseStatus = http.statusCode
            guard http.statusCode == 200 else { return }
            guard let location = location else {
                responseError = AegirDaemonError.brokerError("no download location from \(url.absoluteString)")
                return
            }
            do {
                try? fm.removeItem(at: destination)
                try fm.createDirectory(atPath: destination.deletingLastPathComponent().path,
                                       withIntermediateDirectories: true)
                try fm.moveItem(at: location, to: destination)
            } catch {
                responseError = error
            }
        }
        task.resume()
        guard semaphore.wait(timeout: .now() + 660) == .success else {
            task.cancel()
            throw AegirDaemonError.brokerError("timeout downloading \(url.absoluteString)")
        }
        if let error = responseError {
            if let daemonError = error as? AegirDaemonError { throw daemonError }
            throw AegirDaemonError.brokerError(
                "download of \(url.absoluteString) failed: \(error.localizedDescription)")
        }
        guard responseStatus == 200 else {
            throw AegirDaemonError.brokerError(
                "download of \(url.absoluteString) returned HTTP \(responseStatus)")
        }
    }

    // MARK: - sha256

    /// Streaming SHA256 of a file (models can be many GB), as lowercase hex.
    private func sha256Hex(ofFileAt path: String) throws -> String {
        let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 1024 * 1024)
            guard let chunk = chunk, !chunk.isEmpty else { break }
            hasher.update(data: chunk)
        }
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
