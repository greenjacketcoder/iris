//! the window can stay open all day, so a page that keeps working must not keep growing
use ceri_engine::{
    enter_engine_allocator, Browser, EngineHost, InputEvent, ResourceBundle, Size, APP_ORIGIN, ENGINE_STACK,
};
use windows::Win32::System::{
    ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
    Threading::GetCurrentProcess,
};

// each second makes short-lived objects and swaps rows whose handlers refer to them, as a live
// update does
const PAGE: &str = "<main></main><script>
    let seconds = 0;
    setInterval(() => {
        const rows = Array.from({ length: 50 }, (_, i) => {
            const row = document.createElement('button');
            row.onclick = () => row.append(i);
            return row;
        });
        document.querySelector('main').replaceChildren(...rows);
        Array.from({ length: 1000 }, (_, i) => ({ name: 'sample', rate: i, hosts: [i] }));
        seconds++;
    }, 1000);
</script>";

fn private_mb() -> usize {
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, size_of_val(&counters) as u32) }.unwrap();
    counters.PagefileUsage >> 20
}

fn watch() {
    let _heap = enter_engine_allocator();
    let mut pages = ResourceBundle::default();
    pages.insert("/index.html", "text/html", PAGE).unwrap();
    let size = Size { width: 800.0, height: 600.0 };
    let mut host = EngineHost::with_scale(Browser::new(pages), size, 1.0);
    host.navigate(&format!("{APP_ORIGIN}/index.html")).unwrap();
    let start = private_mb();
    let mut most = start;
    for _ in 0..120 {
        host.input(InputEvent::AdvanceTime(1000)).unwrap();
        most = most.max(private_mb());
    }
    assert_eq!(host.evaluate("String(seconds)").unwrap(), "120", "the page did not run");
    println!("{start} MB at the start, {most} MB at most");
    // measured: 2 MB when all is well, 17 MB when the removed rows are kept, 38 MB when the objects are
    assert!(most - start < 8, "two minutes of updates grew the page from {start} to {most} MB");
}

#[test]
fn a_page_that_keeps_updating_stays_small() {
    std::thread::Builder::new().stack_size(ENGINE_STACK).spawn(watch).unwrap().join().unwrap();
}
