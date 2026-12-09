// swift-tools-version: 5.9
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "certificate_pinning_httpclient",
    platforms: [
        .iOS("16.6")
    ],
    products: [
        .library(name: "certificate-pinning-httpclient", targets: ["certificate_pinning_httpclient"])
    ],
    dependencies: [
        .package(name: "FlutterFramework", path: "../FlutterFramework")
    ],
    targets: [
        .target(
            name: "certificate_pinning_httpclient",
            dependencies: [
                .product(name: "FlutterFramework", package: "FlutterFramework")
            ]
        )
    ]
)
