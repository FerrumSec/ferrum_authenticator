//
//  HeroMarkView.swift
//  FerrumAuthenticator
//
//  The animated Ferrum Authenticator mark shared by the Onboarding screen
//  (`s1`'s "Hero mark" group) and the Lock screen (`s2`'s "Hero mark"
//  group) — `assets/README.md` confirms these two groups are byte-identical
//  in the design file, one Lottie export (`assets/lottie/hero-mark.json`)
//  covers both.
//
//  Lottie decision (revisited this pass, same conclusion as S3/S4 — see
//  `FerrumAuthenticatorApp.swift`'s header comment for the earlier
//  reasoning): this Xcode project has *no* Swift Package reference of any
//  kind yet (`project.pbxproj` has zero `XCRemoteSwiftPackageReference`/
//  `XCSwiftPackageProductDependency` entries — checked directly, not
//  assumed). Adding `lottie-ios` from here would mean hand-authoring that
//  entire reference graph (the remote package reference, its requirement/
//  version rule, the product dependency, the target's package product
//  dependency list, and a `Package.resolved` the build can satisfy without
//  ever reaching Xcode's own resolver UI) with no prior entry in this file
//  to model it on and no way to validate the result short of a full
//  `xcodebuild` run that itself depends on resolving a package over the
//  network for the first time — a materially different, higher-blast-radius
//  edit than the build-setting tweaks this session has made by hand so far.
//  That's still not a safe blind edit, so this stays a native SwiftUI
//  reconstruction (option 2), not a Lottie-rendered view.
//
//  What's reconstructed, read live from the Quar scene graph
//  (`get_scene_context` on `s1_hero`/`s1_mark` and their children) rather
//  than guessed from the flattened app-icon PNG: the halo, floor glow, and
//  floor ring are soft radial-gradient ellipses; the mark itself is a
//  metal-gradient shackle and body, a dark groove, a green-rimmed display
//  face with a radial core glow, two dashed "radar" arcs, a dashed tick
//  ring, a solid timer ring, a countdown pie wedge, and six code dots below
//  it — same silhouette as `assets/app-icon/ferrum-authenticator-icon-1024.png`,
//  just without that PNG's baked-in dark square background. Every offset,
//  size, color, and gradient stop below is the scene graph's own value
//  (each node's `xy`/`size`/`radius`/fill), not estimated from a screenshot;
//  the handful of 1-2px decorative highlight/shade stroke paths on the
//  shackle and body were *not* reproduced one-for-one (SwiftUI shape
//  reconstruction of open bezier paths for a sub-pixel sheen isn't worth
//  the fragility) — the gradient fills alone already read as a metal
//  padlock at this size.
//
//  Animation — what actually moves, per the scene graph's `animated` keys
//  (`s1_halo`/`s1_floor_glow` opacity, `s1_mark` position.y, `s1_mk_core`
//  opacity, `s1_mk_ticks` rotation), matching `assets/README.md`'s own
//  description ("bob, rotating ticks, pulsing display, floor glow"):
//  - the whole mark bobs gently up and down,
//  - the halo, floor glow, and the display's core glow pulse in opacity,
//  - the tick ring behind the display spins continuously.
//  `Quar`'s drop-shadow effects on the shackle/body/rim (dropped from the
//  Lottie export too, per `assets/README.md`) are approximated here with a
//  plain SwiftUI `.shadow`, since nothing stops the native reconstruction
//  from having one even though the Lottie file doesn't.
//
//  Reduce Motion (FR-AX-2): every looping animation here has a static
//  fallback, matching `CodeRowView`'s existing
//  `accessibilityReduceMotion`-gated convention — bob, pulse, and spin all
//  freeze at a fixed mid-point value instead of animating when the user has
//  Reduce Motion on.
//

import SwiftUI

struct HeroMarkView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var bobUp = false
    @State private var pulseUp = false

    // MARK: Design-space sizes/offsets — points, 1:1 with the Quar scene
    // graph's own local units (the "Hero mark" group's children's `xy`/
    // `size`/`radius`, before the group's own 1.1x scale on the artboard;
    // left unscaled here since the artboard has no outer horizontal padding
    // around this group the way `OnboardingView`/`LockScreenView`'s content
    // stacks do — rendering at the artboard's literal 1.1x would push the
    // halo's soft edge past the content padding on narrower phones).

    private let haloSize = CGSize(width: 330, height: 300)
    private let haloOffsetDown: CGFloat = 22
    private let floorGlowSize = CGSize(width: 208, height: 26)
    private let floorRingSize = CGSize(width: 232, height: 30)
    private let floorOffsetDown: CGFloat = 134

    // Note: the scene graph's `xy` is Y-up (positive = above center); every
    // constant here is converted to SwiftUI's Y-down offset (`-xy.y`), so a
    // node whose design `xy.y` is +58 (shackle, above center) becomes -58
    // here, and one whose `xy.y` is -32 (body, below center) becomes +32.
    private let shackleSize = CGSize(width: 116, height: 84)
    private let shackleOffsetDown: CGFloat = -58
    private let bodySize = CGSize(width: 160, height: 128)
    private let bodyCornerRadius: CGFloat = 28
    private let bodyOffsetDown: CGFloat = 32
    private let grooveSize = CGSize(width: 136, height: 104)
    private let grooveCornerRadius: CGFloat = 16
    private let faceSize = CGSize(width: 128, height: 96)
    private let faceCornerRadius: CGFloat = 12
    private let coreGlowSize = CGSize(width: 116, height: 88)
    private let coreOffsetDown: CGFloat = 28
    private let rimSize = CGSize(width: 132, height: 100)
    private let rimCornerRadius: CGFloat = 14
    private let displayOffsetDown: CGFloat = 26

    private let outerArcDiameter: CGFloat = 104
    private let innerArcDiameter: CGFloat = 84
    private let ticksDiameter: CGFloat = 64
    private let timerRingDiameter: CGFloat = 54
    private let pieDiameter: CGFloat = 43

    private let dotDiameter: CGFloat = 8.4
    private let dotOffsetDown: CGFloat = 65.5
    private let dotXOffsets: [CGFloat] = [-37, -24, -11, 11, 24, 37]

    private let metal = LinearGradient(
        colors: [
            Color(hex: 0xC9CDD2), Color(hex: 0x6F747B), Color(hex: 0x2A2D32),
            Color(hex: 0x858A91), Color(hex: 0x33363B), Color(hex: 0x14161A),
        ],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    var body: some View {
        ZStack {
            halo
            floorRing
            floorGlow
            mark
                .offset(y: bobUp ? -3 : 3)
        }
        .frame(width: haloSize.width, height: haloSize.height)
        .accessibilityHidden(true)
        .onAppear(perform: startAnimationsIfAllowed)
    }

    // MARK: Halo / floor

    private var halo: some View {
        Ellipse()
            .fill(
                RadialGradient(
                    stops: [
                        .init(color: Color(hex: 0x2BD24A, opacity: 0.18), location: 0),
                        .init(color: Color(hex: 0x2BD24A, opacity: 0.07), location: 0.55),
                        .init(color: Color(hex: 0x2BD24A, opacity: 0), location: 1),
                    ],
                    center: .center,
                    startRadius: 0,
                    endRadius: haloSize.width / 2
                )
            )
            .frame(width: haloSize.width, height: haloSize.height)
            .offset(y: haloOffsetDown)
            .opacity(pulseUp ? 1 : 0.6)
    }

    private var floorGlow: some View {
        Ellipse()
            .fill(
                RadialGradient(
                    stops: [
                        .init(color: Color(hex: 0x6CF56A, opacity: 0.45), location: 0),
                        .init(color: Color(hex: 0x6CF56A, opacity: 0.12), location: 0.6),
                        .init(color: Color(hex: 0x6CF56A, opacity: 0), location: 1),
                    ],
                    center: .center,
                    startRadius: 0,
                    endRadius: floorGlowSize.width / 2
                )
            )
            .frame(width: floorGlowSize.width, height: floorGlowSize.height)
            .offset(y: floorOffsetDown)
            .opacity((pulseUp ? 1 : 0.6) * 0.6)
    }

    private var floorRing: some View {
        Ellipse()
            .stroke(Color(hex: 0x6CF56A, opacity: 0.22), lineWidth: 1)
            .frame(width: floorRingSize.width, height: floorRingSize.height)
            .offset(y: floorOffsetDown)
    }

    // MARK: The padlock mark

    private var mark: some View {
        ZStack {
            shackle
            body_
            groove
            face
            coreGlow
            rim
            display
            dots
        }
    }

    private var shackle: some View {
        ShackleShape()
            .fill(metal)
            .overlay(
                ShackleShape()
                    .stroke(Color.white.opacity(0.25), lineWidth: 1.2)
            )
            .frame(width: shackleSize.width, height: shackleSize.height)
            .offset(y: shackleOffsetDown)
    }

    private var body_: some View {
        RoundedRectangle(cornerRadius: bodyCornerRadius)
            .fill(metal)
            .shadow(color: .black.opacity(0.5), radius: 10, y: 6)
            .frame(width: bodySize.width, height: bodySize.height)
            .offset(y: bodyOffsetDown)
    }

    private var groove: some View {
        RoundedRectangle(cornerRadius: grooveCornerRadius)
            .fill(Color(hex: 0x08090C))
            .frame(width: grooveSize.width, height: grooveSize.height)
            .offset(y: bodyOffsetDown)
    }

    private var face: some View {
        RoundedRectangle(cornerRadius: faceCornerRadius)
            .fill(
                RadialGradient(
                    colors: [Color(hex: 0x0F3D1C), Color(hex: 0x07190C), Color(hex: 0x030A05)],
                    center: .center,
                    startRadius: 0,
                    endRadius: faceSize.width / 2
                )
            )
            .frame(width: faceSize.width, height: faceSize.height)
            .offset(y: bodyOffsetDown)
    }

    private var coreGlow: some View {
        Ellipse()
            .fill(
                RadialGradient(
                    colors: [Color(hex: 0x2BD24A, opacity: 0.45), Color(hex: 0x127028, opacity: 0)],
                    center: .center,
                    startRadius: 0,
                    endRadius: coreGlowSize.width / 2
                )
            )
            .frame(width: coreGlowSize.width, height: coreGlowSize.height)
            .offset(y: coreOffsetDown)
            .opacity(pulseUp ? 0.9 : 0.5)
    }

    private var rim: some View {
        RoundedRectangle(cornerRadius: rimCornerRadius)
            .stroke(FerrumTheme.accent.opacity(0.9), lineWidth: 2)
            .shadow(color: FerrumTheme.accent.opacity(0.5), radius: 4)
            .frame(width: rimSize.width, height: rimSize.height)
            .offset(y: bodyOffsetDown)
    }

    /// The countdown-timer display: two dashed "radar" arcs, the rotating
    /// tick ring, the solid timer ring, and the countdown pie wedge — all
    /// centered on the display, `s1_mk_arc1`/`s1_mk_arc2`/`s1_mk_ticks`/
    /// `s1_mk_ring`/`s1_mk_pie` in the scene graph.
    private var display: some View {
        ZStack {
            Circle()
                .stroke(
                    Color(hex: 0x52E85A, opacity: 0.35),
                    style: StrokeStyle(lineWidth: 1.6, dash: [58.08, 105.27])
                )
                .frame(width: outerArcDiameter, height: outerArcDiameter)
                .rotationEffect(.degrees(-32))

            Circle()
                .stroke(
                    Color(hex: 0x52E85A, opacity: 0.5),
                    style: StrokeStyle(lineWidth: 1.6, dash: [55.71, 76.24])
                )
                .frame(width: innerArcDiameter, height: innerArcDiameter)
                .rotationEffect(.degrees(-38))

            rotatingTicks

            Circle()
                .stroke(Color(hex: 0x52E85A), lineWidth: 4)
                .shadow(color: Color(hex: 0x52E85A, opacity: 0.6), radius: 5)
                .frame(width: timerRingDiameter, height: timerRingDiameter)

            PieSlice(startAngle: .degrees(-90), endAngle: .degrees(205))
                .fill(
                    LinearGradient(
                        colors: [Color(hex: 0xEAFFEA), Color(hex: 0x7DFB86), Color(hex: 0x1FBF45)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )
                .overlay(
                    PieSlice(startAngle: .degrees(-90), endAngle: .degrees(205))
                        .stroke(Color(hex: 0xB8FFBE), lineWidth: 1.5)
                )
                .frame(width: pieDiameter, height: pieDiameter)
        }
        .offset(y: displayOffsetDown)
    }

    private var rotatingTicks: some View {
        TimelineView(.animation(paused: reduceMotion)) { timeline in
            let period = 9.0
            let progress = reduceMotion
                ? 0
                : timeline.date.timeIntervalSinceReferenceDate
                    .truncatingRemainder(dividingBy: period) / period
            Circle()
                .stroke(
                    Color(hex: 0x52E85A, opacity: 0.6),
                    style: StrokeStyle(lineWidth: 1.4, dash: [1.5, 5.2])
                )
                .frame(width: ticksDiameter, height: ticksDiameter)
                .rotationEffect(.degrees(progress * 360))
        }
    }

    private var dots: some View {
        ZStack {
            ForEach(Array(dotXOffsets.enumerated()), id: \.offset) { _, dx in
                Circle()
                    .fill(Color(hex: 0xA4FFA8))
                    .frame(width: dotDiameter, height: dotDiameter)
                    .shadow(color: Color(hex: 0xA4FFA8, opacity: 0.6), radius: 2)
                    .offset(x: dx)
            }
        }
        .offset(y: dotOffsetDown)
    }

    // MARK: Animation start/stop

    private func startAnimationsIfAllowed() {
        guard !reduceMotion else { return }
        withAnimation(.easeInOut(duration: 3.2).repeatForever(autoreverses: true)) {
            bobUp = true
        }
        withAnimation(.easeInOut(duration: 2.6).repeatForever(autoreverses: true)) {
            pulseUp = true
        }
    }
}

/// A half-torus-ish padlock shackle: an open arc, thick enough to read as
/// metal, matching `s1_mk_shackle`'s silhouette (`type: "path"`) closely
/// enough at icon size without reproducing its exact bezier control points.
private struct ShackleShape: Shape {
    func path(in rect: CGRect) -> Path {
        let lineWidth = rect.width * 0.26
        let diameter = rect.width - lineWidth
        // A trimmed ellipse, not `addArc`, so the "which half" question has
        // an unambiguous answer: `trimmedPath(from: 0.5, to: 1.0)` keeps the
        // top half (9 o'clock through 12 through 3 o'clock) regardless of
        // the coordinate system's y-direction, giving the dome (∩) shape a
        // shackle needs — the legs' open ends sit on the circle's own
        // horizontal diameter, which this positions near the bottom of
        // `rect` so they read as continuing down into the lock body below.
        let centerY = rect.maxY - lineWidth / 2
        let circleRect = CGRect(
            x: rect.midX - diameter / 2,
            y: centerY - diameter / 2,
            width: diameter,
            height: diameter
        )
        let full = Path(ellipseIn: circleRect)
        return full.trimmedPath(from: 0.5, to: 1.0)
            .strokedPath(StrokeStyle(lineWidth: lineWidth, lineCap: .round))
    }
}

/// A pie/wedge shape for the countdown display's filled slice
/// (`s1_mk_pie`): a line to center, an arc, closed back to center.
private struct PieSlice: Shape {
    var startAngle: Angle
    var endAngle: Angle

    func path(in rect: CGRect) -> Path {
        let center = CGPoint(x: rect.midX, y: rect.midY)
        let radius = min(rect.width, rect.height) / 2
        var path = Path()
        path.move(to: center)
        path.addArc(center: center, radius: radius, startAngle: startAngle, endAngle: endAngle, clockwise: false)
        path.closeSubpath()
        return path
    }
}

#Preview {
    HeroMarkView()
        .padding(60)
        .background(FerrumTheme.background)
}
