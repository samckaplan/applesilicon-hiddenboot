import CoreGraphics
import Foundation
import ImageIO

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("\(message)\n".utf8))
    exit(1)
}

func checkIcon(_ fixture: URL, expectedAlpha: UInt8) {
    let name = fixture.lastPathComponent
    guard let source = CGImageSourceCreateWithURL(fixture as CFURL, nil),
          let type = CGImageSourceGetType(source), type as String == "com.apple.icns"
    else {
        fail("\(name): Apple's ImageIO could not open an ICNS image")
    }

    // Both fixtures contain ten ICNS representations, including Retina variants.
    let count = CGImageSourceGetCount(source)
    guard count == 10 else {
        fail("\(name): expected ten ICNS representations, decoded \(count)")
    }

    var sizes: [Int] = []
    var pixels = 0
    for index in 0..<count {
        guard let image = CGImageSourceCreateImageAtIndex(source, index, nil) else {
            fail("\(name): could not decode representation \(index)")
        }
        let width = image.width
        let height = image.height
        guard width == height, (16...1024).contains(width) else {
            fail("\(name): unexpected dimensions for representation \(index): \(width)×\(height)")
        }

        var rgba = [UInt8](repeating: 0, count: width * height * 4)
        rgba.withUnsafeMutableBytes { bytes in
            let format = CGBitmapInfo.byteOrder32Big.rawValue | CGImageAlphaInfo.premultipliedLast.rawValue
            guard let context = CGContext(
                data: bytes.baseAddress, width: width, height: height, bitsPerComponent: 8,
                bytesPerRow: width * 4, space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: format
            ) else {
                fail("\(name): could not create an RGBA8 decoding buffer")
            }
            context.setBlendMode(.copy)
            context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
        }
        for offset in stride(from: 3, to: rgba.count, by: 4) where rgba[offset] != expectedAlpha {
            let pixel = offset / 4
            fail("\(name) \(width)×\(height): pixel (\(pixel % width), \(pixel / width)) has alpha \(rgba[offset]), expected \(expectedAlpha)")
        }
        sizes.append(width)
        pixels += width * height
    }

    guard sizes.sorted() == [16, 32, 32, 64, 128, 256, 256, 512, 512, 1024] else {
        fail("\(name): unexpected representation sizes \(sizes.sorted())")
    }
    print("\(name): ImageIO decoded \(count) representations; \(pixels) pixels verified at alpha \(expectedAlpha)/255")
}

let fixtures = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent("fixtures", isDirectory: true)
checkIcon(fixtures.appendingPathComponent("transparent.icns"), expectedAlpha: 0)
checkIcon(fixtures.appendingPathComponent("opaque-control.icns"), expectedAlpha: 255)
