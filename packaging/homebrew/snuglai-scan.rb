# typed: false
# frozen_string_literal: true

# Homebrew formula for snuglai-scan.
# Lives in the tap repository: edragon12/homebrew-tap  ->  Formula/snuglai-scan.rb
# Install with:  brew install edragon12/tap/snuglai-scan
#
# Checksums below are the SHA-256 values of the previous release archives.
# Replace them from the v0.3.0 SHA256SUMS when that release is published.
#   (version is set to 0.3.0 below)
#   7ef55ab9b2f1505e62809f85cf7992cf812ac8148b919b0beb90f25048cb2b1f        sha256 of snuglai-scan_VERSION_darwin-arm64.tar.gz  (from the release SHA256SUMS)
#   8ce79cb090f27f655bab2e32a8196b78ac575f89c27e86e43d3b9f165f11b0ce        sha256 of snuglai-scan_VERSION_darwin-amd64.tar.gz
#   eb02c5457a570f38862a891571ac495a86414093553b32b52c19165fe83f308c         sha256 of snuglai-scan_VERSION_linux-arm64.tar.gz
#   b202f696e672b43672cb50d9b0ab62a957051cf36f542fca6867abd7156d3956         sha256 of snuglai-scan_VERSION_linux-amd64.tar.gz
# They are filled in from the release SHA256SUMS after each tagged release.
# This copy lives in the scanner repo for reference; the tap repo edragon12/homebrew-tap serves it.
class SnuglaiScan < Formula
  desc "Read-only, local AI risk scanner behind the Snuglai AI Risk Audit"
  homepage "https://snuglai.com/ai-risk-audit.html"
  version "0.3.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/edragon12/snuglai-scan/releases/download/v#{version}/snuglai-scan_#{version}_darwin-arm64.tar.gz"
      sha256 "7ef55ab9b2f1505e62809f85cf7992cf812ac8148b919b0beb90f25048cb2b1f"
    end
    on_intel do
      url "https://github.com/edragon12/snuglai-scan/releases/download/v#{version}/snuglai-scan_#{version}_darwin-amd64.tar.gz"
      sha256 "8ce79cb090f27f655bab2e32a8196b78ac575f89c27e86e43d3b9f165f11b0ce"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/edragon12/snuglai-scan/releases/download/v#{version}/snuglai-scan_#{version}_linux-arm64.tar.gz"
      sha256 "eb02c5457a570f38862a891571ac495a86414093553b32b52c19165fe83f308c"
    end
    on_intel do
      url "https://github.com/edragon12/snuglai-scan/releases/download/v#{version}/snuglai-scan_#{version}_linux-amd64.tar.gz"
      sha256 "b202f696e672b43672cb50d9b0ab62a957051cf36f542fca6867abd7156d3956"
    end
  end

  def install
    bin.install "snuglai-scan"
  end

  def caveats
    <<~EOS
      snuglai-scan is read-only and sends no telemetry.
      Run it as your normal user (not root):
        snuglai-scan --out ~/snuglai-report
      Reports list hostnames, usernames and file paths. Treat them as confidential.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/snuglai-scan --version")
    # Scan a throwaway home directory so the test never reads the real user's files.
    (testpath/"home").mkpath
    system bin/"snuglai-scan", "--home", testpath/"home", "--no-probe", "--no-docker",
           "--quiet", "--json-only", "--out", testpath/"report"
    assert_predicate testpath/"report", :directory?
  end
end

