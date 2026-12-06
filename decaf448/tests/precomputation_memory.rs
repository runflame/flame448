//! The heap that a `VartimeDecafPrecomputation` takes for each static
//! element.
//!
//! The documentation of the type gives two figures, because the two
//! backends keep different tables: 12 kB for each element on the serial
//! backend, whose tables hold 64 affine points of 192 bytes, and 16 kB on
//! the AVX2 backend, whose tables hold 64 projective points of 256 bytes.
//! This file measures what the type really allocates, with an allocator
//! that counts, and compares it with the figure for the backend in use.
//! It is run in every configuration, so each figure is checked where its
//! backend runs; a change of either table shows up here, and with it the
//! sentences to bring in line: the documentation of
//! `VartimeDecafPrecomputation` and the section "Backends" of `README.md`.
//!
//! The allocator counts for each thread apart, so the other tests of the
//! file and the test harness do not disturb a measurement.
//! The same allocator measures the scratch space of scalar batch inversion.

#![cfg(feature = "alloc")]
// Points are written in upper case, as in the formulas.
#![allow(non_snake_case)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use decaf448::__internals::selected_backend;
use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::VartimeDecafPrecomputation;
use decaf448::traits::VartimePrecomputedMultiscalarMul;
use decaf448::{DecafPoint, Scalar};

/// The system allocator, with a count of the bytes that the current thread
/// has allocated and not yet given back.
struct CountingAllocator;

thread_local! {
    // A plain number with no destructor: reading it allocates nothing, so
    // the allocator may use it.
    static HELD: Cell<isize> = const { Cell::new(0) };
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        HELD.with(|held| held.set(held.get() + layout.size() as isize));
        ALLOCATED.with(|total| total.set(total.get().wrapping_add(layout.size())));
        // SAFETY: the caller's contract is that of the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.with(|held| held.set(held.get() - layout.size() as isize));
        // SAFETY: `pointer` came from `alloc` above, with this layout.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// The bytes that this thread holds on the heap.
fn held() -> isize {
    HELD.with(|held| held.get())
}

/// What the documentation says a static element takes on each backend.
fn documented_bytes_for_an_element() -> isize {
    match selected_backend() {
        // 64 odd multiples in affine cached form: three field elements of
        // eight 64-bit limbs each.
        "serial" => 64 * 192,
        // 64 odd multiples in the cached form of the vector backend: four
        // field elements of sixteen 32-bit limbs each.
        "avx2" => 64 * 256,
        other => panic!("no figure is documented for the backend {other}"),
    }
}

#[test]
fn the_allocator_counts() {
    let before = held();
    // Through `black_box`, or a compiler that sees the block unused may
    // leave the allocation out.
    let block = std::hint::black_box(vec![0u8; 1000]);
    assert_eq!(held() - before, 1000);
    drop(block);
    assert_eq!(held(), before);
}

#[test]
fn batch_inversion_allocates_one_prefix_per_scalar() {
    for n in [0, 1, 37] {
        let mut scalars = [Scalar::from(3u8); 37];
        let before = ALLOCATED.with(Cell::get);
        let result = Scalar::batch_invert(std::hint::black_box(&mut scalars[..n]));
        let bytes = ALLOCATED.with(Cell::get).wrapping_sub(before);
        assert_eq!(bytes, n * core::mem::size_of::<[u64; 8]>());
        assert_eq!(result, scalars[..n].iter().product::<Scalar>());
    }
}

#[test]
fn a_static_element_takes_the_documented_heap() {
    // A build for AVX2 has to be measuring the vector tables.
    #[cfg(all(
        target_arch = "x86_64",
        target_feature = "avx2",
        not(decaf448_backend = "serial")
    ))]
    assert_eq!(selected_backend(), "avx2");

    let for_an_element = documented_bytes_for_an_element();
    assert!(for_an_element == 12_288 || for_an_element == 16_384);

    let B = DECAF_BASEPOINT_POINT;
    for count in [0usize, 1, 2, 16] {
        let elements: Vec<DecafPoint> = (1..=count as u64).map(|i| B * Scalar::from(i)).collect();
        let scalars: Vec<Scalar> = (1..=count as u64).map(Scalar::from).collect();

        let before = held();
        let precomputation = VartimeDecafPrecomputation::new(&elements);
        assert_eq!(
            held() - before,
            count as isize * for_an_element,
            "{count} static elements on the {} backend",
            selected_backend()
        );

        // A sum takes more while it runs and keeps none of it.
        let sum = precomputation.vartime_multiscalar_mul(&scalars);
        assert_eq!(held() - before, count as isize * for_an_element);

        // The tables are the real ones: 1·B + 2·(2·B) + … + n·(n·B) is
        // (1 + 4 + … + n²)·B.
        let squares: u64 = (1..=count as u64).map(|i| i * i).sum();
        assert_eq!(sum, B * Scalar::from(squares));

        drop(precomputation);
        assert_eq!(held(), before);
    }
}
