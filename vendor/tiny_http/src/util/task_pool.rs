use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

/// Manages a collection of threads.
///
/// A new thread is created every time all the existing threads are full.
/// Any idle thread will automatically die after a few seconds.
pub struct TaskPool {
    sharing: Arc<Sharing>,
}

struct Sharing {
    // list of the tasks to be done by worker threads
    todo: Mutex<VecDeque<Box<dyn FnMut() + Send>>>,

    // condvar that will be notified whenever a task is added to `todo`
    condvar: Condvar,

    // number of total worker threads running
    active_tasks: AtomicUsize,

    // number of idle worker threads
    waiting_tasks: AtomicUsize,
}

/// Minimum number of active threads.
static MIN_THREADS: usize = 4;
/// Maximum number of worker threads to bound OS thread exhaustion.
static MAX_THREADS: usize = 64;
/// Maximum queued tasks when all worker threads are busy.
static MAX_QUEUED: usize = 128;

struct Registration<'a> {
    nb: &'a AtomicUsize,
}

impl<'a> Registration<'a> {
    fn new(nb: &'a AtomicUsize) -> Registration<'a> {
        nb.fetch_add(1, Ordering::Release);
        Registration { nb }
    }
}

impl<'a> Drop for Registration<'a> {
    fn drop(&mut self) {
        self.nb.fetch_sub(1, Ordering::Release);
    }
}

struct ActiveGuard<'a> {
    nb: &'a AtomicUsize,
}

impl<'a> Drop for ActiveGuard<'a> {
    fn drop(&mut self) {
        self.nb.fetch_sub(1, Ordering::Release);
    }
}

impl TaskPool {
    pub fn new() -> TaskPool {
        let pool = TaskPool {
            sharing: Arc::new(Sharing {
                todo: Mutex::new(VecDeque::new()),
                condvar: Condvar::new(),
                active_tasks: AtomicUsize::new(0),
                waiting_tasks: AtomicUsize::new(0),
            }),
        };

        for _ in 0..MIN_THREADS {
            pool.sharing.active_tasks.fetch_add(1, Ordering::AcqRel);
            pool.add_thread(None);
        }

        pool
    }

    /// Current number of active worker threads in the pool.
    pub fn active_count(&self) -> usize {
        self.sharing.active_tasks.load(Ordering::Acquire)
    }

    /// Whether the pool can accept another task immediately (free thread, room to grow,
    /// or room in the bounded backlog queue).
    pub fn has_capacity(&self) -> bool {
        if self.sharing.waiting_tasks.load(Ordering::Acquire) > 0
            || self.sharing.active_tasks.load(Ordering::Acquire) < MAX_THREADS
        {
            return true;
        }
        self.sharing.todo.lock().unwrap().len() < MAX_QUEUED
    }

    /// Executes a function in a thread, returning `false` when both the worker pool
    /// (`MAX_THREADS`) and backlog queue (`MAX_QUEUED`) are saturated.
    /// Atomically reserves a slot up to `MAX_THREADS` before spawning so concurrent
    /// bursts cannot overshoot the thread cap; beyond that, queues up to `MAX_QUEUED`.
    pub fn try_spawn(&self, code: Box<dyn FnMut() + Send>) -> bool {
        let mut queue = self.sharing.todo.lock().unwrap();

        // Spawn a new worker thread whenever all currently sleeping workers already have
        // pending tasks waiting in `queue` (prevents burst head-of-line blocking where a
        // sudden burst of idle sockets strands subsequent requests in `queue` while free
        // slots up to `MAX_THREADS` go unused).
        let waiting = self.sharing.waiting_tasks.load(Ordering::Acquire);
        let reserved = queue.len() >= waiting && {
            let mut cur = self.sharing.active_tasks.load(Ordering::Acquire);
            loop {
                if cur >= MAX_THREADS {
                    break false;
                }
                match self.sharing.active_tasks.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break true,
                    Err(actual) => cur = actual,
                }
            }
        };

        if reserved {
            drop(queue);
            self.add_thread(Some(code))
        } else if queue.len() < MAX_QUEUED {
            queue.push_back(code);
            self.sharing.condvar.notify_one();
            true
        } else {
            false
        }
    }

    fn add_thread(&self, initial_fn: Option<Box<dyn FnMut() + Send>>) -> bool {
        let sharing = self.sharing.clone();

        let spawned = thread::Builder::new().spawn(move || {
            let _active_guard = ActiveGuard {
                nb: &sharing.active_tasks,
            };

            if let Some(mut f) = initial_fn {
                f();
            }

            loop {
                let mut task: Box<dyn FnMut() + Send> = {
                    let mut todo = sharing.todo.lock().unwrap();

                    let task;
                    loop {
                        if let Some(poped_task) = todo.pop_front() {
                            task = poped_task;
                            break;
                        }
                        let _waiting_guard = Registration::new(&sharing.waiting_tasks);

                        let received =
                            if sharing.active_tasks.load(Ordering::Acquire) <= MIN_THREADS {
                                todo = sharing.condvar.wait(todo).unwrap();
                                true
                            } else {
                                let (new_lock, waitres) = sharing
                                    .condvar
                                    .wait_timeout(todo, Duration::from_millis(5000))
                                    .unwrap();
                                todo = new_lock;
                                !waitres.timed_out()
                            };

                        if !received && todo.is_empty() {
                            return;
                        }
                    }

                    task
                };

                task();
            }
        });
        if spawned.is_err() {
            self.sharing.active_tasks.fetch_sub(1, Ordering::AcqRel);
            false
        } else {
            true
        }
    }
}

impl Drop for TaskPool {
    fn drop(&mut self) {
        self.sharing
            .active_tasks
            .store(999_999_999, Ordering::Release);
        self.sharing.condvar.notify_all();
    }
}
