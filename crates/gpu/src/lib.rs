//! Graphics-card miner for the Autolykos v2 lane, through wgpu (Vulkan, DirectX 12 or
//! Metal). Results are rechecked on the processor before use.
#![forbid(unsafe_code)]
use frith_autolykos::N;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};
use wgpu::util::DeviceExt;

const PARTS: usize = 4;
const PART_BYTES: u64 = (N as u64 / PARTS as u64) * 32;
const GROUP: u32 = 64;
/// Elements built per submission, short enough to stay clear of driver timeouts.
const BUILD_STEP: u32 = 1 << 21;
const DEBUG_ITEMS: u32 = 1024;
/// Hits reported per search; more are dropped. `autolykos.wgsl` holds it too.
pub const MAX_HITS: usize = 1024;

pub struct Gpu {
    device: wgpu::Device,
    queue: wgpu::Queue,
    name: String,
    build: (wgpu::ComputePipeline, wgpu::BindGroup),
    mine: (wgpu::ComputePipeline, wgpu::BindGroup),
    params: wgpu::Buffer,
    found: wgpu::Buffer,
    debug: wgpu::Buffer,
    readback: wgpu::Buffer,
    height: Option<u32>,
    /// The first error the driver reported. The card must then be opened again.
    fault: Arc<Mutex<Option<String>>>,
}

/// Keeps the first error: later ones usually follow from it.
fn report(fault: &Mutex<Option<String>>, error: String) {
    let mut fault = fault.lock().unwrap_or_else(PoisonError::into_inner);
    fault.get_or_insert(error);
}
fn words(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
}
fn limbs(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_be_bytes(*c))
}
/// Dispatch size covering `items` invocations, within the 65,535 limit per dimension.
fn groups(items: u32) -> (u32, u32) {
    let total = items.div_ceil(GROUP);
    let x = total.min(32_768);
    (x, total.div_ceil(x))
}

/// A card and the driver interface it is reached through.
fn label(adapter: &wgpu::Adapter) -> String {
    let info = adapter.get_info();
    format!("{} ({})", info.name, info.backend)
}
/// Every adapter under the name `cards` gives it: the second of two equal ones ends in "#2".
fn adapters() -> Vec<(String, wgpu::Adapter)> {
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
    let all = pollster::block_on(instance.enumerate_adapters(wgpu::Backends::all()));
    let names = numbered(all.iter().map(label).collect());
    names.into_iter().zip(all).collect()
}
fn numbered(names: Vec<String>) -> Vec<String> {
    let nth = |i: usize| names[..=i].iter().filter(|n| **n == names[i]).count();
    let name = |i: usize| match nth(i) {
        1 => names[i].clone(),
        n => format!("{} #{n}", names[i]),
    };
    (0..names.len()).map(name).collect()
}
/// Every graphics card this computer offers, once per driver interface. The processor's
/// software renderers come last.
pub fn cards() -> Vec<String> {
    let mut all = adapters();
    all.sort_by_key(|(_, a)| a.get_info().device_type == wgpu::DeviceType::Cpu);
    all.into_iter().map(|(name, _)| name).collect()
}
/// The cards to mine with when none is named, each once: every separate card, or the one
/// built into the processor when there is no other.
pub fn usable() -> Vec<String> {
    use wgpu::{Backend, DeviceType};
    let all = adapters();
    let of = |kind: DeviceType, backend: Backend| -> Vec<String> {
        let fits = |a: &wgpu::Adapter| {
            let (info, have) = (a.get_info(), a.limits());
            info.device_type == kind
                && info.backend == backend
                && have.max_storage_buffer_binding_size >= PART_BYTES
                && have.max_buffer_size >= PART_BYTES
        };
        let fit = all.iter().filter(|(_, a)| fits(a));
        fit.map(|(name, _)| name.clone()).collect()
    };
    [DeviceType::DiscreteGpu, DeviceType::IntegratedGpu]
        .into_iter()
        .flat_map(|k| [Backend::Vulkan, Backend::Dx12, Backend::Metal].map(|b| (k, b)))
        .map(|(kind, backend)| of(kind, backend))
        .find(|cards| !cards.is_empty())
        .unwrap_or_default()
}
/// Whether `card`, as `cards` names it, is drawn by the processor.
pub fn software(card: &str) -> bool {
    adapters()
        .iter()
        .any(|(name, a)| name == card && a.get_info().device_type == wgpu::DeviceType::Cpu)
}

impl Gpu {
    /// Opens the fastest graphics card with room for the 2 GiB table.
    pub fn new() -> Result<Self, String> {
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            ..Default::default()
        }))
        .map_err(|e| format!("no graphics card: {e}"))?;
        Self::open(label(&adapter), adapter)
    }
    /// Opens the first card in `cards` whose name contains `choice`, ignoring case.
    pub fn choose(choice: &str) -> Result<Self, String> {
        let want = choice.to_lowercase();
        let (name, adapter) = adapters()
            .into_iter()
            .find(|(name, _)| name.to_lowercase().contains(&want))
            .ok_or_else(|| {
                format!("no graphics card matches {choice:?}; see frith-miner --list-cards")
            })?;
        Self::open(name, adapter)
    }
    fn open(name: String, adapter: wgpu::Adapter) -> Result<Self, String> {
        let have = adapter.limits();
        if have.max_storage_buffer_binding_size < PART_BYTES || have.max_buffer_size < PART_BYTES {
            return Err(format!("{name} cannot hold 512 MiB buffers"));
        }
        let limits = wgpu::Limits {
            max_storage_buffer_binding_size: PART_BYTES,
            max_buffer_size: PART_BYTES,
            max_storage_buffers_per_shader_stage: 8,
            ..wgpu::Limits::default()
        };
        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("frith"),
            required_limits: limits,
            ..Default::default()
        }))
        .map_err(|e| format!("{name}: {e}"))?;
        let fault = Arc::new(Mutex::new(None));
        let first = fault.clone();
        // Without a handler, an error such as a full card ends the program.
        device.on_uncaptured_error(Arc::new(move |e: wgpu::Error| {
            report(&first, e.to_string());
        }));
        // A lost card is not reported as an error: commands just do nothing.
        let first = fault.clone();
        device.set_device_lost_callback(move |_, text| {
            report(&first, format!("card lost: {text}"));
        });
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("autolykos"),
            source: wgpu::ShaderSource::Wgsl(include_str!("autolykos.wgsl").into()),
        });
        let storage = |label, size| {
            device.create_buffer(&wgpu::BufferDescriptor {
                label: Some(label),
                size,
                usage: wgpu::BufferUsages::STORAGE
                    | wgpu::BufferUsages::COPY_SRC
                    | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            })
        };
        let table: Vec<_> = (0..PARTS).map(|_| storage("table", PART_BYTES)).collect();
        let found = storage("found", 4 + 4 * MAX_HITS as u64);
        let debug = storage("debug", u64::from(DEBUG_ITEMS) * 32);
        let params = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("params"),
            contents: &[0; 96],
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        });
        let readback = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("readback"),
            size: u64::from(DEBUG_ITEMS) * 32,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let pipeline = |entry: &str| {
            let pipe = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
                label: Some(entry),
                layout: None,
                module: &module,
                entry_point: Some(entry),
                compilation_options: Default::default(),
                cache: None,
            });
            let mut buffers = vec![&params];
            buffers.extend(&table);
            if entry == "mine" {
                buffers.extend([&found, &debug]);
            }
            let entries: Vec<_> = buffers
                .iter()
                .enumerate()
                .map(|(i, b)| wgpu::BindGroupEntry {
                    binding: i as u32,
                    resource: b.as_entire_binding(),
                })
                .collect();
            let group = device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some(entry),
                layout: &pipe.get_bind_group_layout(0),
                entries: &entries,
            });
            (pipe, group)
        };
        let (build, mine) = (pipeline("build"), pipeline("mine"));
        let gpu = Self {
            device,
            queue,
            name,
            build,
            mine,
            params,
            found,
            debug,
            readback,
            height: None,
            fault,
        };
        gpu.check()?;
        Ok(gpu)
    }
    /// Fails once the driver has reported any error, as results may then be missing.
    fn check(&self) -> Result<(), String> {
        let fault = self.fault.lock().unwrap_or_else(PoisonError::into_inner);
        fault
            .as_ref()
            .map_or(Ok(()), |e| Err(format!("{}: {e}", self.name)))
    }
    /// Runs `work`, turning a driver failure, also one the library panics on, into an error.
    fn guarded<T>(&self, work: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        self.check()?;
        let done = catch_unwind(AssertUnwindSafe(work))
            .unwrap_or_else(|_| Err(format!("{}: driver failure", self.name)));
        if let Err(e) = &done {
            report(&self.fault, e.clone());
        }
        self.check()?;
        done
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Shader parameters; `numbers` are base, count, height, prefix and debug.
    fn set(&self, msg: &[u8; 32], target: &[u8; 32], numbers: [u32; 5]) {
        let mut p: Vec<u32> = words(msg).chain(limbs(target)).collect();
        p.extend(numbers);
        p.extend([0; 3]);
        let bytes: Vec<u8> = p.iter().flat_map(|w| w.to_le_bytes()).collect();
        self.queue.write_buffer(&self.params, 0, &bytes);
    }
    fn run(
        &self,
        (pipe, group): &(wgpu::ComputePipeline, wgpu::BindGroup),
        items: u32,
        then: impl FnOnce(&mut wgpu::CommandEncoder),
    ) {
        let mut enc = self.device.create_command_encoder(&Default::default());
        {
            let mut pass = enc.begin_compute_pass(&Default::default());
            pass.set_pipeline(pipe);
            pass.set_bind_group(0, group, &[]);
            let (x, y) = groups(items);
            pass.dispatch_workgroups(x, y, 1);
        }
        then(&mut enc);
        self.queue.submit([enc.finish()]);
    }
    fn read(&self, from: &wgpu::Buffer, len: u64) -> Result<Vec<u8>, String> {
        let mut enc = self.device.create_command_encoder(&Default::default());
        enc.copy_buffer_to_buffer(from, 0, &self.readback, 0, len);
        self.queue.submit([enc.finish()]);
        let (tx, rx) = mpsc::channel();
        self.readback
            .map_async(wgpu::MapMode::Read, 0..len, move |r| {
                let _ = tx.send(r);
            });
        self.device
            .poll(wgpu::PollType::wait_indefinitely())
            .map_err(|e| e.to_string())?;
        rx.recv()
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let out = self
            .readback
            .get_mapped_range(0..len)
            .map_err(|e| e.to_string())?
            .to_vec();
        self.readback.unmap();
        Ok(out)
    }
    /// Builds the table for `height` unless it is already there. `rest` is called with the
    /// time each step took, and may sleep to limit heat.
    pub fn table(&mut self, height: u32, rest: impl Fn(Duration)) -> Result<(), String> {
        if self.height == Some(height) {
            return Ok(());
        }
        self.height = None;
        self.guarded(|| {
            for base in (0..N).step_by(BUILD_STEP as usize) {
                let began = Instant::now();
                self.set(&[0; 32], &[0; 32], [base, BUILD_STEP, height, 0, 0]);
                self.run(&self.build, BUILD_STEP, |_| {});
                self.device
                    .poll(wgpu::PollType::wait_indefinitely())
                    .map_err(|e| e.to_string())?;
                rest(began.elapsed());
            }
            Ok(())
        })?;
        self.height = Some(height);
        Ok(())
    }
    /// Tries nonces `prefix << 32 | low` for `low` in `start..start + count` against the
    /// table's height, returning up to `MAX_HITS` nonces whose hit is at most `target`.
    pub fn search(
        &self,
        msg: &[u8; 32],
        target: &[u8; 32],
        prefix: u32,
        start: u32,
        count: u32,
    ) -> Result<Vec<u64>, String> {
        let height = self.height.ok_or("no table")?;
        let f = self.guarded(|| {
            self.queue.write_buffer(&self.found, 0, &[0; 4]);
            self.set(msg, target, [start, count, height, prefix, 0]);
            self.run(&self.mine, count, |_| {});
            self.read(&self.found, 4 + 4 * MAX_HITS as u64)
        })?;
        let mut w = words(&f);
        let n = (w.next().unwrap_or(0) as usize).min(MAX_HITS);
        Ok(w.take(n)
            .map(|low| u64::from(prefix) << 32 | u64::from(low))
            .collect())
    }
    /// Hits for up to 1024 nonces, for checking against the processor version.
    pub fn hits(
        &self,
        msg: &[u8; 32],
        prefix: u32,
        start: u32,
        count: u32,
    ) -> Result<Vec<[u8; 32]>, String> {
        let count = count.min(DEBUG_ITEMS);
        let height = self.height.ok_or("no table")?;
        let raw = self.guarded(|| {
            self.set(msg, &[0; 32], [start, count, height, prefix, 1]);
            self.run(&self.mine, count, |_| {});
            self.read(&self.debug, u64::from(count) * 32)
        })?;
        Ok(raw
            .as_chunks::<32>()
            .0
            .iter()
            .map(|c| {
                let mut out = [0; 32];
                for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(words(c)) {
                    o.copy_from_slice(&w.to_be_bytes());
                }
                out
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Works a third of the time: a laptop's card overheats within seconds at full load.
    fn rest(worked: Duration) {
        std::thread::sleep(worked * 2);
    }

    #[test]
    fn equal_cards_get_different_names() {
        let names = ["A", "B", "A", "A"].map(String::from).to_vec();
        assert_eq!(numbered(names), ["A", "B", "A #2", "A #3"]);
    }

    /// Every card and driver interface gives the processor's answers. Software renderers
    /// are left out: they take half an hour.
    #[test]
    #[ignore = "needs a graphics card"]
    fn every_card_matches_the_processor() {
        let msg = [7; 32];
        let cards: Vec<_> = cards().into_iter().filter(|c| !software(c)).collect();
        assert!(!cards.is_empty());
        for card in &cards {
            // A card that shares main memory may not have the last card's table back yet.
            std::thread::sleep(Duration::from_secs(10));
            let t = std::time::Instant::now();
            let mut gpu = match Gpu::choose(card) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("{card}: not usable: {e}");
                    continue;
                }
            };
            gpu.table(31, rest).unwrap();
            let hits = gpu.hits(&msg, 3, 500, 64).unwrap();
            for (k, hit) in hits.iter().enumerate() {
                let nonce = (3u64 << 32 | (500 + k as u64)).to_be_bytes();
                assert_eq!(
                    *hit,
                    frith_autolykos::hit(&msg, &nonce, 31),
                    "{card}: nonce {k}"
                );
            }
            eprintln!(
                "{card}: 64 hits match the processor, {:.1} s",
                t.elapsed().as_secs_f64()
            );
        }
    }

    #[test]
    #[ignore = "needs a graphics card"]
    fn a_lost_card_is_an_error_and_can_be_opened_again() {
        let mut gpu = Gpu::new().unwrap();
        gpu.table(1, rest).unwrap();
        gpu.device.destroy();
        eprintln!("{}", gpu.table(2, |_| {}).unwrap_err());
        assert!(gpu.search(&[9; 32], &[0xff; 32], 1, 0, 1 << 10).is_err());
        drop(gpu);
        let mut gpu = Gpu::new().unwrap();
        gpu.table(1, rest).unwrap();
        gpu.device.destroy();
        assert!(gpu.search(&[9; 32], &[0xff; 32], 1, 0, 1 << 10).is_err());
        assert!(gpu.table(2, |_| {}).is_err());
        drop(gpu);
        let mut gpu = Gpu::new().unwrap();
        gpu.table(2, rest).unwrap();
        let hits = gpu.hits(&[9; 32], 0, 0, 1).unwrap();
        assert_eq!(hits[0], frith_autolykos::hit(&[9; 32], &[0; 8], 2));
    }
    #[test]
    #[ignore = "needs a graphics card"]
    fn matches_the_processor() {
        let mut gpu = match Gpu::new() {
            Ok(g) => g,
            Err(e) => panic!("{e}"),
        };
        let t = std::time::Instant::now();
        gpu.table(77, rest).unwrap();
        eprintln!(
            "{}: table in {:.2} s with rests",
            gpu.name(),
            t.elapsed().as_secs_f64()
        );
        let msg = [9; 32];
        let hits = gpu.hits(&msg, 5, 1000, 256).unwrap();
        for (k, hit) in hits.iter().enumerate() {
            let nonce = (5u64 << 32 | (1000 + k as u64)).to_be_bytes();
            assert_eq!(*hit, frith_autolykos::hit(&msg, &nonce, 77), "nonce {k}");
        }
        // A target that about one nonce in 2^12 meets.
        let mut target = [0xff; 32];
        target[0] = 0;
        target[1] = 0x0f;
        let found = gpu.search(&msg, &target, 5, 0, 1 << 16).unwrap();
        assert!(
            !found.is_empty() && found.len() <= MAX_HITS,
            "{}",
            found.len()
        );
        for n in found {
            assert!(frith_autolykos::hit(&msg, &n.to_be_bytes(), 77) <= target);
        }
        // One that every nonce meets: as many different ones as there is room for.
        let mut full = gpu.search(&msg, &[0xff; 32], 5, 0, 1 << 16).unwrap();
        full.sort_unstable();
        full.dedup();
        assert_eq!(full.len(), MAX_HITS);
        let mut worked = Duration::ZERO;
        let mut tries = 0u64;
        while worked.as_secs() < 5 {
            let t = std::time::Instant::now();
            gpu.search(&msg, &[0; 32], 6, tries as u32, 1 << 24)
                .unwrap();
            worked += t.elapsed();
            tries += 1 << 24;
            rest(t.elapsed());
        }
        eprintln!(
            "mining: {:.1} million hashes/s",
            tries as f64 / worked.as_secs_f64() / 1e6
        );
    }
}
