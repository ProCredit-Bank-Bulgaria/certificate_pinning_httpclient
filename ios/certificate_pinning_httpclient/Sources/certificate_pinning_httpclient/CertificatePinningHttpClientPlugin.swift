/**
 * Copyright 2022 CriticalBlue Ltd.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
 * associated documentation files (the "Software"), to deal in the Software without restriction,
 * including without limitation the rights to use, copy, modify, merge, publish, distribute,
 * sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all copies or
 * substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
 * NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
 * DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT
 * OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */

import Flutter
import Foundation
import Security

/// Provides the platform side of the certificate pinning: a facility to probe the certificates
/// presented on any particular URL, so that Dart can implement the pinning against them.
///
/// The method channel runs on a background task queue because fetching the certificates makes
/// blocking calls.
public class CertificatePinningHttpClientPlugin: NSObject, FlutterPlugin {

    public static func register(with registrar: FlutterPluginRegistrar) {
        let messenger = registrar.messenger()
        let channel = FlutterMethodChannel(
            name: "certificate_pinning_httpclient",
            binaryMessenger: messenger,
            codec: FlutterStandardMethodCodec.sharedInstance(),
            taskQueue: messenger.makeBackgroundTaskQueue?()
        )
        registrar.addMethodCallDelegate(CertificatePinningHttpClientPlugin(), channel: channel)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard call.method == "fetchHostCertificates" else {
            result(FlutterMethodNotImplemented)
            return
        }

        let urlString = (call.arguments as? [String: Any])?["url"] as? String
        guard let urlString, let url = URL(string: urlString) else {
            result(FlutterError(
                code: "-1",
                message: NSURLErrorDomain,
                details: "Fetch host certificates invalid URL: \(urlString ?? "(null)")"
            ))
            return
        }

        result(HostCertificatesFetcher().fetchCertificates(for: url))
    }
}

/// Obtains the certificate chain of a host in order to implement the pinning.
///
/// It implements a `URLSessionTaskDelegate` that is called upon the initial connection to get the
/// certificates. The connection is dropped at that point.
final class HostCertificatesFetcher: NSObject, URLSessionTaskDelegate {

    /// Timeout in seconds for getting the host certificates.
    private static let fetchCertificatesTimeout: TimeInterval = 3

    /// Host certificates for the current connection.
    private var hostCertificates: [FlutterStandardTypedData]?

    /// Fetches the certificates for a host by setting up an HTTPS GET request and harvesting the
    /// certificates. Blocks until the request is completed.
    func fetchCertificates(for url: URL) -> [FlutterStandardTypedData]? {
        // There are no certificates initially.
        hostCertificates = nil

        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.timeoutIntervalForResource = Self.fetchCertificatesTimeout
        let session = URLSession(configuration: sessionConfig, delegate: self, delegateQueue: nil)
        // The session retains its delegate until it is invalidated.
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url)
        request.timeoutInterval = Self.fetchCertificatesTimeout
        request.httpMethod = "GET"

        let certFetchComplete = DispatchSemaphore(value: 0)
        var certFetchError: Error?
        let task = session.dataTask(with: request) { _, _, error in
            certFetchError = error
            certFetchComplete.signal()
        }
        task.resume()

        // The request has its own timeouts, so there is no timeout on the wait.
        certFetchComplete.wait()

        // The error is expected to be "cancelled", because the challenge below is always deliberately
        // failed: the request does not need to succeed to retrieve the certificates.
        guard let error = certFetchError else {
            // No error means the challenge was not called. Don't return any host certificates.
            NSLog("Failed to get host certificates: Error: unknown\n")
            return nil
        }
        guard (error as NSError).code == NSURLErrorCancelled else {
            NSLog("Failed to get host certificates: Error: %@\n", error.localizedDescription)
            return nil
        }

        // The certificates were collected by the challenge handler below.
        return hostCertificates
    }

    /// Collects the host certificates using the server trust challenge.
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        // Ignore any requests that are not related to server trust. As in the original
        // implementation the challenge is not answered, which leaves the request to time out.
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            return
        }

        guard let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        // Evaluate the trust so that the chain is built. The result is deliberately ignored: the
        // chain of an untrusted host is still returned, because the Dart side does the pinning by
        // comparing the SPKI hashes of the certificates.
        _ = SecTrustEvaluateWithError(serverTrust, nil)

        // Collect all the certificates in the chain.
        guard let chain = SecTrustCopyCertificateChain(serverTrust) as? [SecCertificate] else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        hostCertificates = chain.map {
            FlutterStandardTypedData(bytes: SecCertificateCopyData($0) as Data)
        }

        // Fail the challenge as only the certificates were wanted.
        completionHandler(.cancelAuthenticationChallenge, nil)
    }
}
