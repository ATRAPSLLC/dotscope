//! CIL host adapter for control-flow unflattening.
//!
//! All target-agnostic CFF detection, state resolution, and CFG rewiring live
//! in [`analyssa::passes::unflattening`]. This module re-exports those types
//! pinned to [`CilTarget`] and provides [`CffReconstructionPass`], the
//! CIL-side [`SsaPass`] wrapper that consumes pre-detected dispatchers from
//! [`GenericFlattening`](crate::deobfuscation::techniques::generic::GenericFlattening)
//! and updates [`AnalysisContext`] and [`CompilerContext`] tracking state.

use std::{collections::HashMap, sync::Arc, time::Instant};

pub use analyssa::passes::unflattening::{
    Dispatcher, DispatcherInfo, EntryCondition, EntryPoint, IndexPattern, Location,
    ResolutionStats, StateTransform, UnflattenConfig, UnflatteningPass, UnresolvedReasons,
};
use analyssa::{
    analysis::AnalysisContext as AnalyssaContext,
    events::NullListener,
    scheduling::{PassEnv, SsaPassHost},
};
use dashmap::DashSet;

use crate::{
    analysis::{CilTarget, MethodRef, SsaFunction},
    compiler::{CompilerContext, ModificationScope, PassCapability, SsaPass},
    deobfuscation::context::AnalysisContext,
    metadata::token::Token,
};

/// CIL-pinned alias of [`analyssa::passes::unflattening::CffDetector`].
pub type CffDetector<'a> = analyssa::passes::unflattening::CffDetector<'a, CilTarget>;

/// CIL-pinned alias of [`analyssa::passes::unflattening::CffPattern`].
pub type CffPattern = analyssa::passes::unflattening::CffPattern<CilTarget>;

/// CIL-pinned alias of [`analyssa::passes::unflattening::StateVariable`].
pub type StateVariable = analyssa::passes::unflattening::StateVariable<CilTarget>;

/// CIL-pinned alias of [`analyssa::passes::unflattening::StateVarRef`].
pub type StateVarRef = analyssa::passes::unflattening::StateVarRef<CilTarget>;

/// High-level API: unflatten a CIL SSA function by detecting and rewiring its
/// CFF dispatchers.
///
/// # Arguments
///
/// * `ssa` - The SSA function to unflatten.
/// * `config` - Detection thresholds and scoring weights.
///
/// # Returns
///
/// - `Some(ssa)` if at least one dispatcher edge was rewired (patched clone).
/// - `None` if no dispatcher passed detection or no edges resolved.
#[must_use]
pub fn unflatten(ssa: &SsaFunction, config: &UnflattenConfig) -> Option<SsaFunction> {
    let mut patched = ssa.clone();
    let method = MethodRef::new(Token::new(0));
    let env = PassEnv::<CilTarget>::new(
        &method,
        &NullListener,
        AnalyssaContext::new(CilTarget::x64().machine()),
    );
    let pass = UnflatteningPass::with_config(config.clone());
    match analyssa::scheduling::FunctionPass::run(&pass, &mut patched, &env) {
        Ok(true) => Some(patched),
        Ok(false) | Err(_) => None,
    }
}

/// Control-flow flattening reconstruction pass for the CIL deobfuscation
/// pipeline.
///
/// Consumes pre-detected dispatchers populated during the engine's SSA
/// detection phase, refreshes each dispatcher against the current function via
/// [`Dispatcher::refresh`], delegates edge resolution and rewiring to
/// [`UnflatteningPass::run_with_dispatchers`], and updates the engine's
/// dispatcher and inlining tracking sets.
#[derive(Default)]
pub struct CffReconstructionPass {
    /// Successfully unflattened dispatcher methods (shared with the engine).
    unflattened_dispatchers: Arc<DashSet<Token>>,
    /// All detected dispatcher methods (shared with the engine).
    dispatchers: Arc<DashSet<Token>>,
    /// Pre-detected dispatchers from the detection phase (`method -> dispatchers`).
    pre_detected: HashMap<Token, Vec<Dispatcher>>,
}

impl CffReconstructionPass {
    /// Creates a new CFF reconstruction pass from an analysis context.
    ///
    /// Captures shared references to the context's dispatcher sets so the
    /// engine can inspect which dispatchers were found and unflattened after
    /// the pipeline completes.
    ///
    /// # Arguments
    ///
    /// * `ctx` - The analysis context providing shared dispatcher tracking sets.
    #[must_use]
    pub fn new(ctx: &AnalysisContext) -> Self {
        Self {
            unflattened_dispatchers: Arc::clone(&ctx.unflattened_dispatchers),
            dispatchers: Arc::clone(&ctx.dispatchers),
            pre_detected: HashMap::new(),
        }
    }

    /// Sets the pre-detected dispatchers from the detection phase.
    ///
    /// # Arguments
    ///
    /// * `pre_detected` - Map from method token to pre-detected dispatchers.
    #[must_use]
    pub fn with_pre_detected(mut self, pre_detected: HashMap<Token, Vec<Dispatcher>>) -> Self {
        self.pre_detected = pre_detected;
        self
    }

    /// Creates a pass with standalone state (no shared [`AnalysisContext`]).
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::default()
    }
}

impl SsaPass<CilTarget, CompilerContext> for CffReconstructionPass {
    fn name(&self) -> &'static str {
        "cff-reconstruction"
    }

    fn description(&self) -> &'static str {
        "Recovers original control flow from flattened state machine patterns"
    }

    fn modification_scope(&self) -> ModificationScope {
        ModificationScope::CfgModifying
    }

    fn repairs_ssa(&self) -> bool {
        true
    }

    fn provides(&self) -> &[PassCapability] {
        &[PassCapability::RestoredControlFlow]
    }

    fn requires(&self) -> &[PassCapability] {
        &[PassCapability::ResolvedStaticFields]
    }

    fn reads_peer_ssa(&self) -> bool {
        true
    }

    fn should_run(&self, method: &MethodRef, _host: &CompilerContext) -> bool {
        !self.unflattened_dispatchers.contains(&method.0)
            && self
                .pre_detected
                .get(&method.0)
                .is_some_and(|d| !d.is_empty())
    }

    fn run_on_method(
        &self,
        ssa: &mut SsaFunction,
        method: &MethodRef,
        host: &CompilerContext,
    ) -> analyssa::Result<bool> {
        let method_token = method.0;

        let detected = self.pre_detected.get(&method_token);
        let dispatchers: Vec<Dispatcher> = detected
            .map(|pre| pre.iter().filter_map(|d| d.refresh(ssa)).collect())
            .unwrap_or_default();

        let detected_count = detected.map_or(0, Vec::len);
        if detected_count != dispatchers.len() {
            log::debug!(
                "CFF {:08x}: {} of {detected_count} dispatcher(s) still resolve; \
                 the rest were folded away before this pass ran",
                method_token.value(),
                dispatchers.len(),
            );
        }

        let started = Instant::now();
        let env = host.env(method);
        if UnflatteningPass::run_with_dispatchers(ssa, &dispatchers, &env)? {
            log::debug!(
                "CFF {:08x}: {} block(s), {}ms",
                method_token.value(),
                ssa.blocks().len(),
                started.elapsed().as_millis()
            );

            self.unflattened_dispatchers.insert(method_token);
            self.dispatchers.insert(method_token);
            host.no_inline.insert(method_token);
            host.clear_known_values(method_token);
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, LazyLock};

    use super::*;
    use crate::{
        analysis::{SsaFunction, SsaOp, SsaType},
        assembly::InstructionAssembler,
        deobfuscation::{DetectionWeights, EngineConfig},
        metadata::token::Token,
        testkit::{build_cfg, build_ssa, engine, engine_with, fixture, TestTypeProvider},
        CilObject,
    };

    fn has_switch(ssa: &SsaFunction) -> bool {
        ssa.blocks().iter().any(|block| {
            block
                .instructions()
                .iter()
                .any(|instr| matches!(instr.op(), SsaOp::Switch { .. }))
        })
    }

    fn count_switches(ssa: &SsaFunction) -> usize {
        ssa.blocks()
            .iter()
            .flat_map(|block| block.instructions().iter())
            .filter(|instr| matches!(instr.op(), SsaOp::Switch { .. }))
            .count()
    }

    static TEST_ASSEMBLY: LazyLock<Arc<CilObject>> = LazyLock::new(|| {
        Arc::new(
            CilObject::from_path(fixture("crafted_2.exe")).expect("Failed to load test assembly"),
        )
    });

    fn run_full_deobfuscation(ssa: &mut SsaFunction) -> crate::Result<()> {
        let token = Token::new(0x0600_0001);
        engine().process_ssa(&TEST_ASSEMBLY, ssa, token)?;
        Ok(())
    }

    /// Simple 3-case CIL CFF dispatcher computing `(state ^ 0) % 3`.
    fn simple_cff() -> crate::Result<SsaFunction> {
        let mut asm = InstructionAssembler::new();
        asm.ldc_i4(0)?
            .br("dispatcher")?
            .label("dispatcher")?
            .dup()?
            .stloc_s(2)?
            .ldc_i4(0)?
            .xor()?
            .ldc_i4(3)?
            .rem_un()?
            .switch(&["case0", "case1", "case2"])?
            .br("exit")?
            .label("case0")?
            .ldc_i4(1)?
            .stloc_0()?
            .ldc_i4(1)?
            .br("dispatcher")?
            .label("case1")?
            .ldc_i4(2)?
            .stloc_0()?
            .ldc_i4(2)?
            .br("dispatcher")?
            .label("case2")?
            .ldc_i4(3)?
            .stloc_0()?
            .br("exit")?
            .label("exit")?
            .ret()?;

        let (_, cfg) = build_cfg(asm)?;
        build_ssa(&cfg, &TestTypeProvider::all_i32(0, 3))
    }

    /// `process_ssa` detects flattening by the engine's configuration: with
    /// every detection weight at zero no dispatcher reaches the confidence
    /// threshold, so the switch stays.
    #[test]
    fn process_ssa_detects_flattening_by_the_engine_s_configuration() -> crate::Result<()> {
        let mut ssa = simple_cff()?;
        let mut config = EngineConfig::default();
        config.unflattening.confidence_weights = DetectionWeights {
            case_count_base: 0.0,
            case_count_bonus: 0.0,
            state_variable: 0.0,
            state_update_coverage: 0.0,
            predecessor_ratio: 0.0,
            back_edge_ratio: 0.0,
            exit_blocks: 0.0,
            switch_bonus: 0.0,
            modulo_bonus: 0.0,
            dominance_ratio: 0.0,
            method_coverage: 0.0,
        };
        engine_with(config).process_ssa(&TEST_ASSEMBLY, &mut ssa, Token::new(0x0600_0001))?;
        assert!(
            has_switch(&ssa),
            "no dispatcher is detected, so none is removed:\n{ssa}"
        );
        Ok(())
    }

    #[test]
    fn test_unflatten_simple_cff_pattern() -> crate::Result<()> {
        let mut ssa = simple_cff()?;
        assert!(has_switch(&ssa), "Should have switch before unflattening");
        assert!(count_switches(&ssa) > 0);

        run_full_deobfuscation(&mut ssa)?;
        assert_eq!(
            count_switches(&ssa),
            0,
            "CFF switch should be eliminated after deobfuscation"
        );
        Ok(())
    }

    /// DemoLoop reproduction from `mkaring_controlflow.exe`.
    #[test]
    fn test_unflatten_demoloop_exact() -> crate::Result<()> {
        let mut asm = InstructionAssembler::new();
        asm.ldc_i4_0()?
            .stloc_0()?
            .label("init_state")?
            .ldc_i4(-781_784_372_i32)?
            .label("dispatcher_entry")?
            .ldc_i4(-576_502_913_i32)?
            .xor()?
            .dup()?
            .stloc_s(2)?
            .ldc_i4(7)?
            .rem_un()?
            .switch(&[
                "case0",
                "case1",
                "case2",
                "case3",
                "exit",
                "init_state",
                "case6",
            ])?
            .br_s("exit")?
            .label("case0")?
            .ldloc_1()?
            .ldc_i4_1()?
            .add()?
            .stloc_1()?
            .ldloc_s(2)?
            .ldc_i4(1_975_223_132_i32)?
            .mul()?
            .ldc_i4(483_589_312_i32)?
            .xor()?
            .br_s("dispatcher_entry")?
            .label("case3")?
            .ldloc_0()?
            .ldloc_1()?
            .add()?
            .stloc_0()?
            .ldc_i4(-730_624_750_i32)?
            .br_s("dispatcher_entry")?
            .label("case1")?
            .ldc_i4_1()?
            .stloc_1()?
            .ldloc_s(2)?
            .ldc_i4(-1_381_170_983_i32)?
            .mul()?
            .ldc_i4(-1_625_566_633_i32)?
            .xor()?
            .br_s("dispatcher_entry")?
            .label("case6")?
            .ldloc_1()?
            .ldarg_1()?
            .bgt_s("case6_false")?
            .ldc_i4(-654_475_495_i32)?
            .dup()?
            .br_s("case6_merge")?
            .label("case6_false")?
            .ldc_i4(-1_309_138_752_i32)?
            .dup()?
            .label("case6_merge")?
            .pop()?
            .br_s("dispatcher_entry")?
            .label("case2")?
            .nop()?
            .ldloc_s(2)?
            .ldc_i4(-1_166_059_892_i32)?
            .mul()?
            .ldc_i4(-15_245_519_i32)?
            .xor()?
            .br("dispatcher_entry")?
            .label("exit")?
            .ret()?;

        let (_, cfg) = build_cfg(asm)?;
        let mut ssa = build_ssa(
            &cfg,
            &TestTypeProvider::all_i32(2, 3).arg(0, SsaType::Object),
        )?;

        assert_eq!(count_switches(&ssa), 1);
        run_full_deobfuscation(&mut ssa)?;
        assert_eq!(count_switches(&ssa), 0);
        Ok(())
    }

    /// DemoIfElse reproduction from `mkaring_controlflow.exe`.
    #[test]
    fn test_unflatten_demoifelse_exact() -> crate::Result<()> {
        let mut asm = InstructionAssembler::new();
        asm.ldarg_1()?
            .ldc_i4_0()?
            .bge_s("check_zero")?
            .label("init_state")?
            .ldc_i4(-1_433_646_196_i32)?
            .label("dispatcher_entry")?
            .ldc_i4(-2_107_303_682_i32)?
            .xor()?
            .dup()?
            .stloc_1()?
            .ldc_i4(12)?
            .rem_un()?
            .switch(&[
                "output",
                "check_zero",
                "negative",
                "zero",
                "medium",
                "exit_state",
                "large",
                "small",
                "done",
                "check_small",
                "init_state",
                "check_medium",
            ])?
            .br("done")?
            .label("negative")?
            .ldc_i4(1)?
            .stloc_0()?
            .ldloc_1()?
            .ldc_i4(1_606_139_385_i32)?
            .mul()?
            .ldc_i4(-134_536_511_i32)?
            .xor()?
            .br_s("dispatcher_entry")?
            .label("check_zero")?
            .ldarg_1()?
            .brtrue_s("check_zero_nonzero")?
            .ldc_i4(-61_014_635_i32)?
            .dup()?
            .br_s("check_zero_merge")?
            .label("check_zero_nonzero")?
            .ldc_i4(-1_737_504_033_i32)?
            .dup()?
            .label("check_zero_merge")?
            .pop()?
            .br_s("dispatcher_entry")?
            .label("medium")?
            .ldc_i4(3)?
            .stloc_0()?
            .ldloc_1()?
            .ldc_i4(-1_112_056_451_i32)?
            .mul()?
            .ldc_i4(-957_501_578_i32)?
            .xor()?
            .br("dispatcher_entry")?
            .label("small")?
            .ldc_i4(4)?
            .stloc_0()?
            .ldloc_1()?
            .ldc_i4(1_822_600_615_i32)?
            .mul()?
            .ldc_i4(972_313_123_i32)?
            .xor()?
            .br("dispatcher_entry")?
            .label("check_small")?
            .ldarg_1()?
            .ldc_i4(10)?
            .blt_s("check_small_true")?
            .ldc_i4(-6_576_863_i32)?
            .dup()?
            .br_s("check_small_merge")?
            .label("check_small_true")?
            .ldc_i4(-904_275_411_i32)?
            .dup()?
            .label("check_small_merge")?
            .pop()?
            .br("dispatcher_entry")?
            .label("check_medium")?
            .ldarg_1()?
            .ldc_i4(100)?
            .bge_s("check_medium_large")?
            .ldc_i4(-1_847_017_906_i32)?
            .dup()?
            .br_s("check_medium_merge")?
            .label("check_medium_large")?
            .ldc_i4(-1_069_863_352_i32)?
            .dup()?
            .label("check_medium_merge")?
            .pop()?
            .br("dispatcher_entry")?
            .label("output")?
            .nop()?
            .ldc_i4(-1_184_376_018_i32)?
            .br("dispatcher_entry")?
            .label("zero")?
            .ldc_i4(2)?
            .stloc_0()?
            .ldloc_1()?
            .ldc_i4(-1_658_452_976_i32)?
            .mul()?
            .ldc_i4(-1_485_570_506_i32)?
            .xor()?
            .br("dispatcher_entry")?
            .label("exit_state")?
            .ldloc_1()?
            .ldc_i4(-1_339_746_023_i32)?
            .mul()?
            .ldc_i4(-1_565_321_453_i32)?
            .xor()?
            .br("dispatcher_entry")?
            .label("large")?
            .ldc_i4(5)?
            .stloc_0()?
            .ldc_i4(-546_964_346_i32)?
            .br("dispatcher_entry")?
            .label("done")?
            .ret()?;

        let (_, cfg) = build_cfg(asm)?;
        let mut ssa = build_ssa(
            &cfg,
            &TestTypeProvider::all_i32(2, 2).arg(0, SsaType::Object),
        )?;

        assert_eq!(count_switches(&ssa), 1);
        run_full_deobfuscation(&mut ssa)?;
        assert_eq!(count_switches(&ssa), 0);
        Ok(())
    }

    /// DemoSwitch reproduction from `mkaring_controlflow.exe`.
    #[test]
    fn test_unflatten_demoswitch_exact() -> crate::Result<()> {
        let mut asm = InstructionAssembler::new();
        asm.ldarg_1()?
            .switch(&["nothing", "start", "process", "stop", "reset"])?
            .label("init_state")?
            .ldc_i4(1_109_748_230_i32)?
            .label("dispatcher_entry")?
            .ldc_i4(1_399_323_750_i32)?
            .xor()?
            .dup()?
            .stloc_1()?
            .ldc_i4(14)?
            .rem_un()?
            .switch(&[
                "init_state",
                "state1",
                "process",
                "state3",
                "state4",
                "reset",
                "start",
                "stop",
                "state8",
                "done",
                "output",
                "nothing",
                "state12",
                "unknown",
            ])?
            .br("done")?
            .label("stop")?
            .ldc_i4(4)?
            .stloc_0()?
            .ldc_i4(1_874_087_721_i32)?
            .br_s("dispatcher_entry")?
            .label("state3")?
            .ldloc_1()?
            .ldc_i4(2_035_784_935_i32)?
            .mul()?
            .ldc_i4(1_232_406_471_i32)?
            .xor()?
            .br_s("dispatcher_entry")?
            .label("nothing")?
            .ldc_i4(0)?
            .stloc_0()?
            .ldc_i4(1_654_581_703_i32)?
            .br_s("dispatcher_entry")?
            .label("output")?
            .nop()?
            .ldc_i4(1_061_947_317_i32)?
            .br("dispatcher_entry")?
            .label("unknown")?
            .ldc_i4(6)?
            .stloc_0()?
            .ldc_i4(827_576_000_i32)?
            .br("dispatcher_entry")?
            .label("state12")?
            .ldloc_1()?
            .ldc_i4(1_665_283_153_i32)?
            .mul()?
            .ldc_i4(-1_691_273_355_i32)?
            .xor()?
            .br("dispatcher_entry")?
            .label("state1")?
            .ldloc_1()?
            .ldc_i4(2_085_043_702_i32)?
            .mul()?
            .ldc_i4(964_678_200_i32)?
            .xor()?
            .br("dispatcher_entry")?
            .label("state4")?
            .ldloc_1()?
            .ldc_i4(355_033_724_i32)?
            .mul()?
            .ldc_i4(-844_819_946_i32)?
            .xor()?
            .br("dispatcher_entry")?
            .label("process")?
            .ldc_i4(2)?
            .stloc_0()?
            .ldc_i4(1_649_866_638_i32)?
            .br("dispatcher_entry")?
            .label("state8")?
            .ldloc_1()?
            .ldc_i4(1_697_020_441_i32)?
            .mul()?
            .ldc_i4(464_976_312_i32)?
            .xor()?
            .br("dispatcher_entry")?
            .label("reset")?
            .ldc_i4(5)?
            .stloc_0()?
            .ldc_i4(588_169_916_i32)?
            .br("dispatcher_entry")?
            .label("start")?
            .ldc_i4(1)?
            .stloc_0()?
            .ldc_i4(1_649_866_638_i32)?
            .br("dispatcher_entry")?
            .label("done")?
            .ret()?;

        let (_, cfg) = build_cfg(asm)?;
        let mut ssa = build_ssa(
            &cfg,
            &TestTypeProvider::all_i32(2, 2).arg(0, SsaType::Object),
        )?;

        let initial_switch_count = count_switches(&ssa);
        assert_eq!(initial_switch_count, 2);
        run_full_deobfuscation(&mut ssa)?;
        assert!(count_switches(&ssa) < initial_switch_count);
        Ok(())
    }

    /// NETReactor-style CFF where the state variable is one of many locals.
    #[test]
    fn test_initial_state_preserved_with_multiple_locals() -> crate::Result<()> {
        let mut asm = InstructionAssembler::new();

        asm.ldc_i4(1)?
            .stloc(0)?
            .ldc_i4(0)?
            .stloc(1)?
            .ldc_i4(4)?
            .stloc(2)?
            .ldc_i4(1)?
            .stloc(3)?
            .ldc_i4(10)?
            .stloc_s(4)?
            .br("dispatcher")?
            .label("dispatcher")?
            .ldloc_s(4)?
            .switch(&[
                "case0", "case1", "case2", "case3", "case4", "case5", "case6", "case7", "case8",
                "case9", "case10", "case11", "case12", "case13",
            ])?
            .br("exit")?
            .label("case10")?
            .ldloc(0)?
            .pop()?
            .ldc_i4(3)?
            .stloc_s(4)?
            .br("dispatcher")?
            .label("case3")?
            .ldloc(0)?
            .pop()?
            .ldc_i4(4)?
            .stloc_s(4)?
            .br("dispatcher")?
            .label("case4")?
            .br("exit")?;

        for i in [0, 1, 2, 5, 6, 7, 8, 9, 11, 12, 13] {
            asm.label(&format!("case{i}"))?
                .nop()?
                .ldc_i4(0)?
                .stloc_s(4)?
                .br("dispatcher")?;
        }

        asm.label("exit")?.ret()?;

        let (_, cfg) = build_cfg(asm)?;
        let mut ssa = build_ssa(&cfg, &TestTypeProvider::all_i32(0, 5))?;

        let mut detector = CffDetector::new(&ssa, CilTarget::x64().machine());
        let dispatcher = detector.detect_best().expect("CFF dispatcher detected");
        assert_eq!(dispatcher.initial_state, Some(10));

        run_full_deobfuscation(&mut ssa)?;
        assert_eq!(count_switches(&ssa), 0);
        Ok(())
    }
}
