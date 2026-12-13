//
//  SecretHolderTests.swift
//  FerrumAuthenticatorTests
//
//  `SecretHolders.swift` on its own: the registry `VaultSession.lock()`
//  wipes, the holders the screens keep seeds and passphrases in, and the
//  byte buffer that is really overwritten. No UI, no Keychain, no core —
//  these run anywhere, including natively on the Mac.
//
//  What is pinned, in the terms the code itself uses:
//
//  - wiping the registry reaches every holder that is alive, holds none of
//    them alive itself, and leaves another registry's holders alone;
//  - text and values are *dropped* (a `String` cannot be overwritten);
//  - bytes are *overwritten*, in place, including under a `Data` that was
//    handed out sharing the buffer — and a copy the receiver made for
//    itself is, as stated, out of reach.
//

import Combine
import XCTest
@testable import FerrumAuthenticator

final class SecretHolderTests: XCTestCase {

    private func isAllZeros(_ data: Data) -> Bool {
        data.allSatisfy { $0 == 0 }
    }

    // MARK: The registry

    @MainActor
    func testWipingTheRegistryReachesEveryKindOfHolder() {
        let registry = SecretHolderRegistry()
        let text = SecretText(registry: registry)
        let value = SecretValue<String>(registry: registry)
        let slots = SecretSlots<String>(registry: registry)
        let bytes = SecretBytes(registry: registry)
        text.text = "correct horse battery staple"
        value.hold("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP")
        let token = slots.hold("JBSWY3DPEHPK3PXP")
        bytes.hold(WipeableBytes.utf8(of: "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP"))
        let handedOut = bytes.data

        registry.wipeAll()

        XCTAssertEqual(text.text, "")
        XCTAssertNil(value.value)
        XCTAssertNil(slots.value(for: token))
        XCTAssertEqual(slots.count, 0)
        XCTAssertNil(bytes.data)
        XCTAssertFalse(bytes.isHolding)
        XCTAssertEqual(handedOut.map(isAllZeros), true, "and what had been handed out reads as zeros")
    }

    @MainActor
    func testTheRegistryDoesNotKeepHoldersAlive() {
        let registry = SecretHolderRegistry()
        weak var gone: SecretText?
        do {
            let text = SecretText(registry: registry)
            text.text = "a passphrase"
            gone = text
            XCTAssertEqual(registry.liveHolderCount, 1)
        }

        XCTAssertNil(gone, "a screen's holder goes with the screen; the registry must not hold on to it")
        XCTAssertEqual(registry.liveHolderCount, 0)
        registry.wipeAll() // nothing to reach, and nothing to crash on
    }

    @MainActor
    func testWipingOneRegistryLeavesAnotherRegistrysHoldersAlone() {
        let locked = SecretHolderRegistry()
        let other = SecretHolderRegistry()
        let mine = SecretText(registry: locked)
        let theirs = SecretText(registry: other)
        mine.text = "mine"
        theirs.text = "theirs"

        locked.wipeAll()

        XCTAssertEqual(mine.text, "")
        XCTAssertEqual(theirs.text, "theirs")
    }

    @MainActor
    func testWipingIsRepeatableAndHoldersCanBeUsedAgainAfterwards() {
        // `lock()` runs on every resign-active under "Immediately", also
        // when already locked; and the same screen objects are not reused
        // after a lock, but a holder must not be left unusable either.
        let registry = SecretHolderRegistry()
        let text = SecretText(registry: registry)
        text.text = "first"

        registry.wipeAll()
        registry.wipeAll()
        text.text = "second"

        XCTAssertEqual(text.text, "second")
        registry.wipeAll()
        XCTAssertEqual(text.text, "")
    }

    // MARK: Text and values: dropped

    @MainActor
    func testWipingTextTellsItsFieldSoTheScreenEmptiesToo() {
        let text = SecretText(registry: SecretHolderRegistry())
        text.text = "typed secret"
        var changes = 0
        let observation = text.objectWillChange.sink { changes += 1 }

        text.wipe()
        XCTAssertEqual(changes, 1)

        // Nothing held, nothing to announce.
        text.wipe()
        XCTAssertEqual(changes, 1)
        observation.cancel()
    }

    @MainActor
    func testAValueIsHeldUntilWiped() {
        let value = SecretValue<String>(registry: SecretHolderRegistry())
        XCTAssertNil(value.value)

        value.hold("otpauth://totp/a?secret=AAAA")
        XCTAssertEqual(value.value, "otpauth://totp/a?secret=AAAA")

        value.wipe()
        XCTAssertNil(value.value)
    }

    // MARK: Slots: what a navigation path carries instead of the value

    @MainActor
    func testEachHeldValueGetsItsOwnTokenAndIsReleasedByItAlone() {
        let slots = SecretSlots<String>(registry: SecretHolderRegistry())

        let first = slots.hold("first secret")
        let second = slots.hold("second secret")

        XCTAssertNotEqual(first, second)
        XCTAssertEqual(slots.value(for: first), "first secret")
        XCTAssertEqual(slots.value(for: second), "second secret")

        slots.release(first)

        XCTAssertNil(slots.value(for: first))
        XCTAssertEqual(slots.value(for: second), "second secret", "releasing one screen's value leaves another's")
        XCTAssertEqual(slots.count, 1)
    }

    @MainActor
    func testATokenCarriesNothingOfTheValueItNames() {
        // It is what goes into the navigation path in the value's place.
        let slots = SecretSlots<String>(registry: SecretHolderRegistry())

        let token = slots.hold("JBSWY3DPEHPK3PXP")

        XCTAssertFalse(String(describing: token).contains("JBSWY3DPEHPK3PXP"))
        XCTAssertFalse(String(reflecting: token).contains("JBSWY3DPEHPK3PXP"))
        XCTAssertEqual(Mirror(reflecting: token).children.count, 1, "an identifier and nothing else")
    }

    @MainActor
    func testATokenFromBeforeAWipeFindsNothingAfterwards() {
        let slots = SecretSlots<String>(registry: SecretHolderRegistry())
        let token = slots.hold("secret")

        slots.wipe()

        XCTAssertNil(slots.value(for: token))
        slots.release(token) // releasing what is already gone is harmless
        XCTAssertEqual(slots.count, 0)
    }

    // MARK: Bytes: overwritten

    func testWipeableBytesHoldACopyOfWhatTheyWereGiven() {
        let source: [UInt8] = Array(1...32)

        let bytes = WipeableBytes(copying: source)

        XCTAssertEqual(bytes.count, 32)
        XCTAssertEqual([UInt8](bytes.data), source)
        XCTAssertFalse(bytes.isWiped)
    }

    func testWipingOverwritesTheBufferInPlaceEvenUnderADataThatSharesIt() {
        let bytes = WipeableBytes(copying: [UInt8](repeating: 0xA5, count: 64))
        // What a receiver was handed before the wipe: the same buffer, not
        // a copy of it.
        let handedOut = bytes.data
        let addressBefore = handedOut.withUnsafeBytes { $0.baseAddress }
        XCTAssertEqual(addressBefore, bytes.data.withUnsafeBytes { $0.baseAddress })

        bytes.wipe()

        XCTAssertTrue(bytes.isWiped)
        XCTAssertEqual(handedOut.count, 64, "still there, and still the same length")
        XCTAssertTrue(isAllZeros(handedOut), "the receiver's view of it is zeros now")
        XCTAssertTrue(isAllZeros(bytes.data))
        XCTAssertEqual(
            handedOut.withUnsafeBytes { $0.baseAddress }, addressBefore,
            "overwritten where it was, not replaced by a zeroed copy"
        )
    }

    func testACopyTheReceiverMadeForItselfIsOutOfReach() {
        // Stated plainly in `WipeableBytes`: the core's own copy of the
        // key, the system's copy of a document, are theirs.
        let bytes = WipeableBytes(copying: [UInt8](repeating: 0x7F, count: 16))
        let receiversOwnCopy = [UInt8](bytes.data)

        bytes.wipe()

        XCTAssertEqual(receiversOwnCopy, [UInt8](repeating: 0x7F, count: 16))
    }

    func testWipingLeavesTheCallersSourceToTheCaller() {
        var source = [UInt8](repeating: 0x11, count: 8)

        let bytes = WipeableBytes(copying: source)
        bytes.wipe()

        XCTAssertEqual(source, [UInt8](repeating: 0x11, count: 8), "the source is the caller's to overwrite")
        source.overwriteWithZeros()
        XCTAssertEqual(source, [UInt8](repeating: 0, count: 8))
    }

    func testAHandedOutDataKeepsTheBufferAliveAfterItsOwnerIsGone() {
        // The `Data` must never be left pointing at freed memory: it is
        // what keeps the buffer there.
        var handedOut: Data
        do {
            let bytes = WipeableBytes(copying: [UInt8](repeating: 0x33, count: 48))
            handedOut = bytes.data
        }

        XCTAssertEqual(handedOut, Data(repeating: 0x33, count: 48))
        handedOut = Data()
    }

    func testBytesTooFewForADataToShareAreStillOverwrittenWhereThisObjectHoldsThem() {
        // `Data` keeps 14 bytes or fewer inline, as a copy of its own; the
        // buffer here is overwritten all the same, and nothing crashes.
        let bytes = WipeableBytes(copying: [UInt8](repeating: 0x5A, count: 10))
        let small = bytes.data
        XCTAssertEqual(small, Data(repeating: 0x5A, count: 10))

        bytes.wipe()

        XCTAssertTrue(bytes.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        XCTAssertTrue(isAllZeros(bytes.data))
        XCTAssertEqual(small.count, 10)
    }

    func testWipingTwiceAndWipingNothingAreHarmless() {
        let bytes = WipeableBytes(copying: [UInt8](repeating: 1, count: 4))
        bytes.wipe()
        bytes.wipe()
        XCTAssertTrue(isAllZeros(bytes.data))

        let empty = WipeableBytes(copying: [UInt8]())
        XCTAssertEqual(empty.count, 0)
        XCTAssertEqual(empty.data, Data())
        empty.wipe()
        XCTAssertTrue(empty.isWiped)
    }

    func testWipeableBytesCanBeMadeFromDataAndFromTextAsUTF8() {
        XCTAssertEqual([UInt8](WipeableBytes(copying: Data([9, 8, 7])).data), [9, 8, 7])

        let text = "otpauth://totp/Exämple?secret=JBSWY3DPEHPK3PXP\n"
        let bytes = WipeableBytes.utf8(of: text)

        XCTAssertEqual(bytes.data, Data(text.utf8))
        XCTAssertEqual(bytes.count, text.utf8.count)
    }

    func testAByteArrayIsOverwrittenInPlace() {
        var key = [UInt8](repeating: 0xEE, count: 32)

        key.overwriteWithZeros()

        XCTAssertEqual(key, [UInt8](repeating: 0, count: 32))
        XCTAssertEqual(key.count, 32)

        var nothing: [UInt8] = []
        nothing.overwriteWithZeros()
        XCTAssertTrue(nothing.isEmpty)
    }

    func testADataNobodyElseHoldsIsOverwrittenInPlace() {
        var data = Data(repeating: 0xEE, count: 64)
        let addressBefore = data.withUnsafeBytes { $0.baseAddress }

        data.overwriteWithZeros()

        XCTAssertTrue(isAllZeros(data))
        XCTAssertEqual(data.count, 64)
        XCTAssertEqual(data.withUnsafeBytes { $0.baseAddress }, addressBefore)
    }

    // MARK: Bytes behind a screen

    @MainActor
    func testSecretBytesOverwriteWhatTheyHeldWhenWipedOrReplaced() {
        let holder = SecretBytes(registry: SecretHolderRegistry())
        XCTAssertNil(holder.data)

        let first = WipeableBytes(copying: [UInt8](repeating: 0x41, count: 40))
        holder.hold(first)
        let document = holder.data
        XCTAssertEqual(document, Data(repeating: 0x41, count: 40))

        // A second export before the first was saved.
        let second = WipeableBytes(copying: [UInt8](repeating: 0x42, count: 40))
        holder.hold(second)
        XCTAssertTrue(first.isWiped, "what was held before is overwritten, not merely replaced")
        XCTAssertEqual(document.map(isAllZeros), true)
        XCTAssertEqual(holder.data, Data(repeating: 0x42, count: 40))

        holder.wipe()
        XCTAssertTrue(second.isWiped)
        XCTAssertNil(holder.data)
        holder.wipe()
    }

    // MARK: A wiped field is a new field

    @MainActor
    func testEveryWipeThatTookTextAwayIsCountedSoThatTheFieldCanBeReplaced() {
        // A text view keeps its own undo history; a field drawn from this
        // holder takes `wipes` as its identity, so that a wipe replaces
        // the field (`PastedListEditor`).
        let registry = SecretHolderRegistry()
        let text = SecretText(registry: registry)
        XCTAssertEqual(text.wipes, 0)
        text.wipe()
        XCTAssertEqual(text.wipes, 0, "nothing was held: the field is as it was")

        text.text = "otpauth://totp/a?secret=AAAA"
        var counts: [Int] = []
        let observation = text.objectWillChange.sink { counts.append(text.wipes) }
        text.wipe()
        observation.cancel()
        XCTAssertEqual(text.wipes, 1)
        XCTAssertEqual(counts, [1], "the count has changed by the time the field is told its text is going")
        text.wipe()
        XCTAssertEqual(text.wipes, 1)

        // The lock's wipe counts as any other.
        text.text = "again"
        registry.wipeAll()
        XCTAssertEqual(text.wipes, 2)
        XCTAssertEqual(text.text, "")
        // Typing, and deleting by hand, are not wipes.
        text.text = "typed"
        text.text = ""
        XCTAssertEqual(text.wipes, 2)
    }
}
