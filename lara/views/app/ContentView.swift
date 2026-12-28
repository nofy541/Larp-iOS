//
//  ContentView.swift
//  lara
//
//  Created by ruter on 23.03.26.
//

import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @EnvironmentObject private var mgr: laramgr
    @AppStorage("selectedMethod") private var selectedmethod: method = .hybrid

    @State private var showSettings: Bool = false
    @State private var dlingkcache: Bool = false
    @State private var fetchingProfile: Bool = false

    init() {
        globallogger.capture()
    }

    // MARK: - Setup step state (uses the shared ContentView_StepState enum)

    /// Step 1 — run the exploit (kernel read/write).
    private var exploitState: ContentView_StepState {
        if mgr.dsready { return .done }
        if mgr.dsrunning { return .current }
        if mgr.dsattempted && mgr.dsfailed { return .failed }
        return mgr.profileReady ? .current : .waiting
    }

    /// Step 2 — fetch the kernelcache offsets.
    private var kcacheState: ContentView_StepState {
        if mgr.hasOffsets { return .done }
        if !mgr.dsready { return .waiting }
        return dlingkcache ? .current : .current
    }

    /// Step 3 — initialize the system (VFS / sandbox escape).
    private var systemReady: Bool {
        switch selectedmethod {
        case .hybrid: return mgr.vfsready && mgr.sbxready
        case .vfs:    return mgr.vfsready
        case .sbx:    return mgr.sbxready
        }
    }
    private var systemRunning: Bool { mgr.vfsrunning || mgr.sbxrunning }
    private var systemState: ContentView_StepState {
        if systemReady { return .done }
        if !mgr.hasOffsets { return .waiting }
        if systemRunning { return .current }
        return .current
    }

    private var stepsRemaining: Int {
        var n = 0
        if exploitState != .done { n += 1 }
        if kcacheState != .done { n += 1 }
        if systemState != .done { n += 1 }
        return n
    }

    var body: some View {
        NavigationStack {
            List {
                StatusSection
                SetupSection
                RemoteCallSection
                ActionsSection
            }
            .navigationTitle("Larp")
            .toolbar {
                Button {
                    mgr.showLogs.toggle()
                } label: {
                    Image(systemName: "terminal")
                }
                .accessibilityLabel(Text(L("Logs")))
                Button(action: {
                    showSettings.toggle()
                }) {
                    Image(systemName: "gear")
                }
            }
            .sheet(isPresented: $mgr.showLogs) {
                LogsView(logger: globallogger)
            }
            .sheet(isPresented: $showSettings) {
                SettingsView()
            }
        }
        .onAppear {
            if !mgr.profileReady && !fetchingProfile {
                fetchSignedProfile()
            }
        }
    }

    private func fetchSignedProfile() {
        guard !fetchingProfile else { return }
        fetchingProfile = true
        RemoteProfileUpdater.shared.refreshProfile { ok, status in
            DispatchQueue.main.async {
                offsets_init()
                mgr.profileReady = lara_profile_ready()
                fetchingProfile = false
                print("[profileui] fetch result=\(ok ? 1 : 0) status=\(status) ready=\(mgr.profileReady ? 1 : 0)")
                fflush(stdout)
            }
        }
    }

    // MARK: - Status header

    private var StatusSection: some View {
        Section {
            HStack(spacing: 14) {
                ZStack {
                    Circle().fill(statusTint.opacity(0.18))
                    Image(systemName: statusIcon)
                        .font(.system(size: 22, weight: .semibold))
                        .foregroundColor(statusTint)
                }
                .frame(width: 46, height: 46)

                VStack(alignment: .leading, spacing: 3) {
                    Text(statusSubtitle)
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    Text(statusTitle)
                        .font(.headline)
                }
                Spacer()
            }
            .padding(.vertical, 4)
        }
    }

    private var statusTint: Color {
        if !mgr.profileReady { return .orange }
        if systemState == .done { return .green }
        return .accentColor
    }
    private var statusIcon: String {
        if !mgr.profileReady { return "exclamationmark.triangle.fill" }
        if systemState == .done { return "checkmark.seal.fill" }
        return "checkmark.shield.fill"
    }
    private var statusTitle: String {
        if !mgr.profileReady { return L("Unsupported build") }
        if systemState == .done { return L("Ready to use") }
        return LF("%d step(s) left", stepsRemaining)
    }
    private var statusSubtitle: String {
        if !mgr.profileReady {
            return String(format: "%@ / %@",
                          String(cString: lara_profile_current_machine()),
                          String(cString: lara_profile_current_build()))
        }
        return mgr.dsready ? L("Runtime initialized on this device") : L("Device profile available; runtime initialization required")
    }

    // MARK: - Setup (3 steps)

    private var SetupSection: some View {
        Section {
            // Step 1 — exploit
            StepRow(number: 1,
                    title: L("Start exploit"),
                    subtitle: L("Kernel access on your device"),
                    state: exploitState) {
                exploitTrailing
            }

            if mgr.dsrunning {
                Button(L("Cancel Exploit"), role: .destructive) {
                    mgr.cancelRun()
                }
            }

            if !mgr.profileReady && !mgr.dsrunning && !mgr.dsready {
                unsupportedNotice
            }

            // Step 2 — kernelcache
            StepRow(number: 2,
                    title: L("Fetch kernel data"),
                    subtitle: L("Only needed once"),
                    state: kcacheState) {
                kcacheTrailing
            }

            // Step 3 — initialize system
            StepRow(number: 3,
                    title: L("Prepare system"),
                    subtitle: L("Enables tweaks and effects"),
                    state: systemState) {
                systemTrailing
            }
        } header: {
            HeaderLabel(text: "Setup", icon: "bolt.badge.automatic")
        } footer: {
            Text(L("Do the steps top to bottom. The next one unlocks when the previous is ready."))
        }
    }

    @ViewBuilder private var exploitTrailing: some View {
        switch exploitState {
        case .done:
            doneLabel
        case .current where mgr.dsrunning:
            VStack(alignment: .trailing, spacing: 2) {
                HStack { Text("\(Int(mgr.dsprogress * 100))%"); ProgressView() }
                if !mgr.dsstatus.isEmpty {
                    Text(mgr.dsstatus).font(.caption2).foregroundColor(.secondary)
                        .multilineTextAlignment(.trailing)
                }
            }
        default:
            Button((mgr.dsattempted && mgr.dsfailed) ? L("Retry") : L("Start")) {
                offsets_init()
                mgr.profileReady = lara_profile_ready()
                mgr.run()
            }
            .buttonStyle(.borderedProminent)
            .disabled(mgr.dsready || mgr.dsrunning || isdebugged() || !mgr.profileReady)
        }
    }

    @ViewBuilder private var kcacheTrailing: some View {
        if mgr.hasOffsets {
            doneLabel
        } else if !mgr.dsready {
            lockLabel
        } else if dlingkcache {
            ProgressView()
        } else {
            Button(L("Fetch")) {
                guard !dlingkcache else { return }
                dlingkcache = true
                DispatchQueue.global(qos: .userInitiated).async {
                    let fetched = fetchkcache()
                    if fetched {
                        let dlkc = dlkcache()
                        DispatchQueue.main.async {
                            mgr.hasOffsets = dlkc
                            dlingkcache = false
                        }
                        return
                    }
                    DispatchQueue.main.async {
                        mgr.hasOffsets = false
                        dlingkcache = false
                    }
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(dlingkcache || !mgr.dsready)
        }
    }

    @ViewBuilder private var systemTrailing: some View {
        if systemReady {
            doneLabel
        } else if !mgr.hasOffsets {
            lockLabel
        } else if systemRunning {
            ProgressView()
        } else {
            Button(L("Prepare")) {
                switch selectedmethod {
                case .hybrid:
                    mgr.vfsinit { _ in mgr.sbxescape() }
                case .vfs:
                    mgr.vfsinit()
                case .sbx:
                    mgr.sbxescape()
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(!mgr.hasOffsets || !mgr.dsready || systemRunning || systemReady || isdebugged())
        }
    }

    private var doneLabel: some View {
        Text(L("Done")).font(.subheadline).foregroundColor(.green)
    }
    private var lockLabel: some View {
        Image(systemName: "lock.fill").font(.footnote).foregroundColor(.secondary)
    }

    private var unsupportedNotice: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(L("Unsupported device or iOS build: no signed profile available"))
                .font(.footnote)
                .foregroundColor(.red)
            Text(String(format: "%@ / %@", String(cString: lara_profile_current_machine()), String(cString: lara_profile_current_build())))
                .font(.caption2)
                .foregroundColor(.secondary)
                .monospaced()
            Text(L("This exploit supports iOS 27.0–27.2.1 with a signed profile. Refresh the profile cache or use a supported build."))
                .font(.caption2)
                .foregroundColor(.secondary)
            Button(action: { fetchSignedProfile() }) {
                if fetchingProfile {
                    HStack { Text(L("Fetching Signed Profile...")); ProgressView() }
                } else {
                    Text(L("Fetch Signed Profile"))
                }
            }
            .disabled(fetchingProfile)
        }
    }

    // MARK: - Actions

    private var ActionsSection: some View {
        Section(header: HeaderLabel(text: "Actions", icon: "wrench.and.screwdriver")) {
            Button(L("Respring"), action: {
                mgr.respring()
            })
        }
    }

    // MARK: - RemoteCall

    private var RemoteCallSection: some View {
        Section(header: HeaderLabel(text: "RemoteCall", icon: "syringe")) {
                #if !DISABLE_REMOTECALL
                // init remotecall
                LabeledContent(content: {
                    if mgr.rcready {
                        Image(systemName: "checkmark.circle")
                    } else if mgr.rcrunning {
                        HStack { Text(L("Running...")); ProgressView() }
                    } else if mgr.rcfailed {
                        Image(systemName: "xmark.circle")
                    }
                }) {
                    Button(L("Initalize RemoteCall"), action: {
                        mgr.rcinit(process: "SpringBoard", migbypass: false) { success in
                            if success {
                                mgr.logmsg("rc init succeeded!")
                                let pid = mgr.rccall(name: "getpid")
                                mgr.logmsg("remote getpid() returned: \(pid)")
                            } else {
                                mgr.logmsg("rc init failed")
                                mgr.rcfailed = true
                            }
                        }
                    })
                    .disabled(!mgr.dsready || isdebugged() || mgr.rcrunning || mgr.rcready)
                }

                if mgr.rcready {
                    Button(L("Destroy Remotecall"), action: {
                        mgr.rcdestroy()
                    })
                }

                if let error = mgr.rcLastError ?? mgr.sbProc?.lastError {
                    Text(LF("Error: %@", String(describing: error)))
                        .font(.footnote)
                        .foregroundColor(.red)
                }
                if RemoteCall.isLiveContainerRuntime() && !RemoteCall.isLiveProcessRuntime() {
                    Text(L("RemoteCall needs a PAC-enabled LiveContainer launch context. The main exploit may still work when RemoteCall is unavailable."))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
                if isIOS16() {
                    Text(L("iOS 16 tip: Open Control Center after tapping Initialize RemoteCall. This significantly improves the success rate and speed."))
                        .font(.footnote)
                        .fontWeight(.semibold)
                        .foregroundColor(.orange)
                }
                #endif
                if isdebugged() {
                    Text(L("Not available while a debugger is attached."))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
        }
    }
}

// MARK: - Reusable step row

private struct StepRow<Trailing: View>: View {
    let number: Int
    let title: String
    let subtitle: String
    let state: ContentView_StepState
    @ViewBuilder var trailing: Trailing

    init(number: Int, title: String, subtitle: String,
         state: ContentView_StepState, @ViewBuilder trailing: () -> Trailing) {
        self.number = number
        self.title = title
        self.subtitle = subtitle
        self.state = state
        self.trailing = trailing()
    }

    var body: some View {
        HStack(spacing: 14) {
            badge
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .fontWeight(.medium)
                    .foregroundColor(state == .waiting ? .secondary : .primary)
                Text(subtitle)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            Spacer()
            trailing
        }
        .padding(.vertical, 4)
    }

    @ViewBuilder private var badge: some View {
        ZStack {
            switch state {
            case .done:
                Circle().fill(Color.green)
                Image(systemName: "checkmark").font(.system(size: 13, weight: .bold)).foregroundColor(.white)
            case .failed:
                Circle().fill(Color.red)
                Image(systemName: "exclamationmark").font(.system(size: 13, weight: .bold)).foregroundColor(.white)
            case .current:
                Circle().fill(Color.accentColor)
                Text("\(number)").font(.system(size: 14, weight: .bold)).foregroundColor(.white)
            case .waiting:
                Circle().fill(Color.secondary.opacity(0.25))
                Text("\(number)").font(.system(size: 14, weight: .bold)).foregroundColor(.secondary)
            }
        }
        .frame(width: 29, height: 29)
    }
}

// Mirror of ContentView.stepstate so the row type is usable outside the view.
enum ContentView_StepState { case done, current, waiting, failed }

#Preview {
    ContentView()
        .environmentObject(laramgr())
}
