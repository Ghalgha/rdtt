use image::{DynamicImage, GenericImageView, Rgba};
use rand::Rng;
use serde::Serialize;
use std::{
    cmp::min,
    collections::{HashMap, HashSet},
    error::Error,
    fmt,
    sync::mpsc,
    thread,
    time::Duration,
};

pub const MAX_SLIDER_CHECKS: usize = 2;

#[derive(Clone, Debug)]
pub struct SliderPuzzleV2 {
    pub image: DynamicImage,
    pub size: usize,
    pub swaps: Vec<usize>,
    pub attempts: usize,
}

#[derive(Clone, Debug, Default)]
pub struct SliderGuessV2 {
    pub index: usize,
    pub swaps: Vec<usize>,
    pub score: i64,
    pub score_rgb: i64,
    pub score_luma: i64,
    pub score_text: f64,
    pub consensus_rank: usize,
}

#[derive(Debug)]
pub struct SliderError(pub String);

impl fmt::Display for SliderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl Error for SliderError {}

pub struct SliderCheck {
    pub status: String,
    pub success_token: String,
    pub show_type: String,
}

pub trait CaptchaV2SliderSession {
    fn domain(&self) -> &str;
    fn is_cancelled(&self) -> bool;
    fn device_json(&self) -> String;
    fn captcha_request(
        &mut self,
        method: &str,
        values: &[(&str, &str)],
    ) -> Result<serde_json::Value, Box<dyn Error>>;
    fn perform_captcha_check(
        &mut self,
        session_token: &str,
        browser_fp: &str,
        hash: &str,
        answer_json: &str,
        cursor: &str,
        debug_info: &str,
    ) -> Result<SliderCheck, Box<dyn Error>>;
}

pub fn solve_slider_captcha<S: CaptchaV2SliderSession>(
    session: &mut S,
    session_token: &str,
    browser_fp: &str,
    hash: &str,
    settings: &str,
    debug_info: &str,
) -> Result<String, Box<dyn Error>> {
    let domain = session.domain().to_owned();
    let values = [
        ("session_token", session_token),
        ("domain", domain.as_str()),
        ("adFp", ""),
        ("access_token", ""),
        ("captcha_settings", settings),
    ];
    let response = session
        .captcha_request("captchaNotRobot.getContent", &values)
        .map_err(|e| SliderError(format!("slider getContent failed: {e}")))?;
    let puzzle = parse_slider_puzzle_v2(&response)?;
    eprintln!(
        "[КАПЧА] Слайдер: сетка {}, попыток {}, перестановок {}",
        puzzle.size,
        puzzle.attempts,
        puzzle.swaps.len()
    );

    let guesses = rank_slider_guesses_v2(&puzzle.image, puzzle.size, &puzzle.swaps)?;
    let limit = min(min(puzzle.attempts, MAX_SLIDER_CHECKS), guesses.len());
    if limit == 0 {
        return Err(Box::new(SliderError(
            "slider has no attempts available".into(),
        )));
    }
    eprintln!(
        "[КАПЧА] Слайдер: вариантов {}, проверю {}",
        guesses.len(),
        limit
    );

    let device_json = session.device_json();
    let component_values = [
        ("session_token", session_token),
        ("domain", domain.as_str()),
        ("adFp", ""),
        ("access_token", ""),
        ("browser_fp", browser_fp),
        ("device", device_json.as_str()),
    ];
    session
        .captcha_request("captchaNotRobot.componentDone", &component_values)
        .map_err(|e| SliderError(format!("captcha componentDone failed: {e}")))?;

    for i in 0..limit {
        let guess = &guesses[i];
        eprintln!(
            "[КАПЧА] Слайдер: попытка {}/{} (вариант #{})",
            i + 1,
            limit,
            guess.index
        );
        #[derive(Serialize)]
        struct Answer<'a> {
            value: &'a [usize],
        }
        let answer = serde_json::to_string(&Answer {
            value: &guess.swaps,
        })?;
        let cursor = build_slider_cursor_v2(guess.index, guesses.len());
        let check = session.perform_captcha_check(
            session_token,
            browser_fp,
            hash,
            &answer,
            &cursor,
            debug_info,
        )?;
        if check.status.eq_ignore_ascii_case("ok") {
            if check.success_token.is_empty() {
                return Err(Box::new(SliderError(
                    "captcha success token not found".into(),
                )));
            }
            eprintln!("[КАПЧА] Слайдер принят с попытки {}", i + 1);
            return Ok(check.success_token);
        }
        if check.status.eq_ignore_ascii_case("error_limit") {
            return Err(Box::new(SliderError(
                "captcha session rate limit reached".into(),
            )));
        }
        if i + 1 < limit {
            let delay = rand::thread_rng().gen_range(350..650);
            let until = std::time::Instant::now() + Duration::from_millis(delay);
            while std::time::Instant::now() < until {
                if session.is_cancelled() {
                    return Err(Box::new(SliderError("operation cancelled".into())));
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    Err(Box::new(SliderError("slider guesses exhausted".into())))
}

pub fn parse_slider_puzzle_v2(
    raw: &serde_json::Value,
) -> Result<SliderPuzzleV2, SliderError> {
    let response = raw
        .get("response")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| SliderError(format!("invalid slider content response: {raw}")))?;
    let status = stringify_any(response.get("status"));
    if !status.eq_ignore_ascii_case("ok") {
        if status.eq_ignore_ascii_case("error") || status.eq_ignore_ascii_case("error_limit") {
            return Err(SliderError("captcha session rate limit reached".into()));
        }
        return Err(SliderError(format!("slider getContent status: {status}")));
    }
    let raw_image = stringify_any(response.get("image"));
    if raw_image.is_empty() {
        return Err(SliderError("slider image missing".into()));
    }
    let raw_steps = response
        .get("steps")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| SliderError("slider steps missing".into()))?;
    let mut steps = Vec::with_capacity(raw_steps.len());
    for item in raw_steps {
        let value = item
            .as_i64()
            .or_else(|| item.as_f64().map(|value| value as i64))
            .or_else(|| item.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            .ok_or_else(|| SliderError(format!("invalid numeric value: {item}")))?;
        steps.push(value);
    }
    let (size, swaps, attempts) = split_slider_steps_v2(&steps)?;
    use base64::Engine;
    let raw_image: Vec<u8> = raw_image
        .bytes()
        .filter(|byte| *byte != b'\r' && *byte != b'\n')
        .collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw_image)
        .map_err(|e| SliderError(format!("decode slider image: {e}")))?;
    let decoder = image::codecs::jpeg::JpegDecoder::new(std::io::Cursor::new(bytes))
        .map_err(|e| SliderError(format!("decode slider image: {e}")))?;
    let image = DynamicImage::from_decoder(decoder)
        .map_err(|e| SliderError(format!("decode slider image: {e}")))?;
    Ok(SliderPuzzleV2 {
        image,
        size,
        swaps,
        attempts,
    })
}

pub fn split_slider_steps_v2(
    steps: &[i64],
) -> Result<(usize, Vec<usize>, usize), SliderError> {
    if steps.len() < 3 {
        return Err(SliderError("slider steps payload too short".into()));
    }
    if steps[0] <= 0 {
        return Err(SliderError(format!("invalid slider size: {}", steps[0])));
    }
    let size = usize::try_from(steps[0])
        .map_err(|_| SliderError(format!("invalid slider size: {}", steps[0])))?;
    let mut tail = steps[1..].to_vec();
    let mut attempts = 4usize;
    if tail.len() % 2 != 0 {
        let value = tail.pop().unwrap();
        attempts = usize::try_from(value).unwrap_or(0);
        eprintln!("[КАПЧА] Слайдер: в данных лишний хвост, попыток {attempts}");
    }
    if attempts == 0 {
        attempts = 4;
    }
    if tail.is_empty() || tail.len() % 2 != 0 || tail.iter().any(|v| *v < 0) {
        return Err(SliderError("invalid slider swap payload".into()));
    }
    let swaps = tail
        .into_iter()
        .map(|v| usize::try_from(v).unwrap())
        .collect();
    Ok((size, swaps, attempts))
}

pub fn rank_slider_guesses_v2(
    image: &DynamicImage,
    grid_size: usize,
    swaps: &[usize],
) -> Result<Vec<SliderGuessV2>, SliderError> {
    let candidate_count = swaps.len() / 2;
    if candidate_count == 0 {
        return Err(SliderError("slider has no candidates".into()));
    }

    let mut guesses = Vec::with_capacity(candidate_count);
    for index in 1..=candidate_count {
        let active = active_swaps_for_index_v2(swaps, index);
        let mapping = apply_slider_swaps_v2(grid_size, &active)?;
        let mut guess = SliderGuessV2 {
            index,
            swaps: active,
            ..Default::default()
        };
        guess.score_luma = seam_score_luma_v2(image, grid_size, &mapping);
        guesses.push(guess);
    }

    let mut luma_order = guesses.clone();
    luma_order.sort_by(|a, b| {
        a.score_luma
            .cmp(&b.score_luma)
            .then(a.index.cmp(&b.index))
    });
    let luma_rank: HashMap<usize, usize> = luma_order
        .iter()
        .enumerate()
        .map(|(rank, guess)| (guess.index, rank))
        .collect();

    let stage2_count = min(candidate_count, 12);
    let stage2: HashSet<usize> = luma_order
        .iter()
        .take(stage2_count)
        .map(|guess| guess.index)
        .collect();

    let jobs: Vec<usize> = stage2.iter().copied().collect();
    let worker_count = min(
        thread::available_parallelism().map_or(1, usize::from),
        jobs.len(),
    );
    let (job_tx, job_rx) = mpsc::channel::<usize>();
    let (result_tx, result_rx) = mpsc::channel::<(usize, Result<(i64, f64), SliderError>)>();
    let job_rx = std::sync::Arc::new(std::sync::Mutex::new(job_rx));
    thread::scope(|scope| {
        for _ in 0..worker_count {
            let rx = std::sync::Arc::clone(&job_rx);
            let tx = result_tx.clone();
            let image = image;
            let guesses = &guesses;
            scope.spawn(move || loop {
                let index = match rx.lock().unwrap().recv() {
                    Ok(index) => index,
                    Err(_) => break,
                };
                let result = apply_slider_swaps_v2(
                    grid_size,
                    &guesses[index - 1].swaps,
                )
                .map(|mapping| seam_score_rgb_text_v2(image, grid_size, &mapping));
                if tx.send((index, result)).is_err() {
                    break;
                }
            });
        }
        drop(result_tx);
        for index in jobs {
            let _ = job_tx.send(index);
        }
        drop(job_tx);
    });
    for (index, result) in result_rx {
        let (rgb, text) = result?;
        guesses[index - 1].score_rgb = rgb;
        guesses[index - 1].score_text = text;
    }

    let mut rgb_order: Vec<SliderGuessV2> = guesses
        .iter()
        .filter(|guess| stage2.contains(&guess.index))
        .cloned()
        .collect();
    rgb_order.sort_by(|a, b| {
        a.score_rgb
            .cmp(&b.score_rgb)
            .then(a.index.cmp(&b.index))
    });
    let rgb_rank: HashMap<usize, usize> = rgb_order
        .iter()
        .enumerate()
        .map(|(rank, guess)| (guess.index, rank))
        .collect();

    let mut text_order = rgb_order.clone();
    text_order.sort_by(|a, b| {
        a.score_text
            .total_cmp(&b.score_text)
            .then(a.index.cmp(&b.index))
    });
    let text_rank: HashMap<usize, usize> = text_order
        .iter()
        .enumerate()
        .map(|(rank, guess)| (guess.index, rank))
        .collect();

    for guess in &mut guesses {
        guess.consensus_rank = luma_rank[&guess.index];
        if stage2.contains(&guess.index) {
            guess.consensus_rank += rgb_rank[&guess.index] + text_rank[&guess.index];
        } else {
            guess.consensus_rank += candidate_count;
        }
        guess.score = guess.consensus_rank as i64;
    }
    guesses.sort_by(|a, b| {
        a.consensus_rank
            .cmp(&b.consensus_rank)
            .then(a.score_luma.cmp(&b.score_luma))
            .then(a.index.cmp(&b.index))
    });
    Ok(guesses)
}

pub fn active_swaps_for_index_v2(swaps: &[usize], index: usize) -> Vec<usize> {
    if index == 0 {
        return Vec::new();
    }
    swaps[..min(index.saturating_mul(2), swaps.len())].to_vec()
}

pub fn apply_slider_swaps_v2(
    grid_size: usize,
    swaps: &[usize],
) -> Result<Vec<usize>, SliderError> {
    let tile_count = grid_size.saturating_mul(grid_size);
    if tile_count == 0 {
        return Err(SliderError(format!("invalid slider tile count: {tile_count}")));
    }
    if swaps.len() % 2 != 0 {
        return Err(SliderError(format!(
            "invalid slider swaps length: {}",
            swaps.len()
        )));
    }
    let mut mapping: Vec<usize> = (0..tile_count).collect();
    for pair in swaps.chunks_exact(2) {
        let (left, right) = (pair[0], pair[1]);
        if left >= tile_count || right >= tile_count {
            return Err(SliderError(format!(
                "slider step out of range: {left},{right}"
            )));
        }
        mapping.swap(left, right);
    }
    Ok(mapping)
}

fn slider_tile_rect(
    dimensions: (u32, u32),
    grid_size: usize,
    index: usize,
) -> (u32, u32, u32, u32) {
    let (width, height) = dimensions;
    let col = index % grid_size;
    let row = index / grid_size;
    (
        (col as u32 * width) / grid_size as u32,
        (row as u32 * height) / grid_size as u32,
        ((col + 1) as u32 * width) / grid_size as u32,
        ((row + 1) as u32 * height) / grid_size as u32,
    )
}

fn sample_color_mapped(
    image: &DynamicImage,
    dst: (u32, u32, u32, u32),
    src: (u32, u32, u32, u32),
    x: u32,
    y: u32,
) -> Rgba<u8> {
    let dst_width = (dst.2 - dst.0).max(1);
    let dst_height = (dst.3 - dst.1).max(1);
    let src_x = src.0 + (x - dst.0) * (src.2 - src.0) / dst_width;
    let src_y = src.1 + (y - dst.1) * (src.3 - src.1) / dst_height;
    image.get_pixel(src_x, src_y)
}

fn pixel_diff(a: Rgba<u8>, b: Rgba<u8>) -> i64 {
    (a[0] as i64 - b[0] as i64).abs()
        + (a[1] as i64 - b[1] as i64).abs()
        + (a[2] as i64 - b[2] as i64).abs()
}

fn luma(pixel: Rgba<u8>) -> u8 {
    ((299 * pixel[0] as u32 + 587 * pixel[1] as u32 + 114 * pixel[2] as u32) / 1000)
        as u8
}

pub fn seam_score_luma_v2(
    image: &DynamicImage,
    grid_size: usize,
    mapping: &[usize],
) -> i64 {
    let dimensions = image.dimensions();
    let mut score = 0i64;
    for row in 0..grid_size {
        for col in 0..grid_size.saturating_sub(1) {
            let left = row * grid_size + col;
            let right = left + 1;
            let left_dst = slider_tile_rect(dimensions, grid_size, left);
            let right_dst = slider_tile_rect(dimensions, grid_size, right);
            let left_src = slider_tile_rect(dimensions, grid_size, mapping[left]);
            let right_src = slider_tile_rect(dimensions, grid_size, mapping[right]);
            let height = min(left_dst.3 - left_dst.1, right_dst.3 - right_dst.1);
            for y in 0..height {
                let a = luma(sample_color_mapped(
                    image, left_dst, left_src, left_dst.2 - 1, left_dst.1 + y,
                ));
                let b = luma(sample_color_mapped(
                    image, right_dst, right_src, right_dst.0, right_dst.1 + y,
                ));
                score += (a as i64 - b as i64).abs();
            }
        }
    }
    for row in 0..grid_size.saturating_sub(1) {
        for col in 0..grid_size {
            let top = row * grid_size + col;
            let bottom = (row + 1) * grid_size + col;
            let top_dst = slider_tile_rect(dimensions, grid_size, top);
            let bottom_dst = slider_tile_rect(dimensions, grid_size, bottom);
            let top_src = slider_tile_rect(dimensions, grid_size, mapping[top]);
            let bottom_src = slider_tile_rect(dimensions, grid_size, mapping[bottom]);
            let width = min(top_dst.2 - top_dst.0, bottom_dst.2 - bottom_dst.0);
            for x in 0..width {
                let a = luma(sample_color_mapped(
                    image, top_dst, top_src, top_dst.0 + x, top_dst.3 - 1,
                ));
                let b = luma(sample_color_mapped(
                    image, bottom_dst, bottom_src, bottom_dst.0 + x, bottom_dst.1,
                ));
                score += (a as i64 - b as i64).abs();
            }
        }
    }
    score
}

pub fn seam_score_rgb_text_v2(
    image: &DynamicImage,
    grid_size: usize,
    mapping: &[usize],
) -> (i64, f64) {
    let (width, height) = image.dimensions();
    let height_f = height as f64;
    let text_centers = [height_f * 0.2, height_f * 0.5, height_f * 0.8];
    let sigma = (height_f * 0.14).max(1.0);
    let weight = |y: u32| {
        let distance = text_centers
            .iter()
            .map(|center| (y as f64 - *center).abs())
            .fold(f64::INFINITY, f64::min);
        1.0 + 3.0 * (-(distance * distance) / (2.0 * sigma * sigma)).exp()
    };
    let dimensions = (width, height);
    let (mut rgb_score, mut text_score) = (0i64, 0.0f64);
    for row in 0..grid_size {
        for col in 0..grid_size.saturating_sub(1) {
            let left = row * grid_size + col;
            let right = left + 1;
            let left_dst = slider_tile_rect(dimensions, grid_size, left);
            let right_dst = slider_tile_rect(dimensions, grid_size, right);
            let left_src = slider_tile_rect(dimensions, grid_size, mapping[left]);
            let right_src = slider_tile_rect(dimensions, grid_size, mapping[right]);
            let height = min(left_dst.3 - left_dst.1, right_dst.3 - right_dst.1);
            for y in 0..height {
                let yy = left_dst.1 + y;
                let left_pixel = sample_color_mapped(
                    image, left_dst, left_src, left_dst.2 - 1, yy,
                );
                let right_pixel = sample_color_mapped(
                    image, right_dst, right_src, right_dst.0, yy,
                );
                rgb_score += pixel_diff(left_pixel, right_pixel);
                text_score += weight(yy)
                    * (left_pixel[2] as f64 - right_pixel[2] as f64).abs();
            }
        }
    }
    for row in 0..grid_size.saturating_sub(1) {
        for col in 0..grid_size {
            let top = row * grid_size + col;
            let bottom = (row + 1) * grid_size + col;
            let top_dst = slider_tile_rect(dimensions, grid_size, top);
            let bottom_dst = slider_tile_rect(dimensions, grid_size, bottom);
            let top_src = slider_tile_rect(dimensions, grid_size, mapping[top]);
            let bottom_src = slider_tile_rect(dimensions, grid_size, mapping[bottom]);
            let width = min(top_dst.2 - top_dst.0, bottom_dst.2 - bottom_dst.0);
            for x in 0..width {
                let xx = top_dst.0 + x;
                let top_pixel = sample_color_mapped(
                    image, top_dst, top_src, xx, top_dst.3 - 1,
                );
                let bottom_pixel = sample_color_mapped(
                    image, bottom_dst, bottom_src, xx, bottom_dst.1,
                );
                rgb_score += pixel_diff(top_pixel, bottom_pixel);
                text_score += 0.65
                    * (top_pixel[2] as f64 - bottom_pixel[2] as f64).abs();
            }
        }
    }
    (rgb_score, text_score)
}

pub fn build_slider_cursor_v2(candidate_index: usize, candidate_count: usize) -> String {
    if candidate_count == 0 {
        return "[]".into();
    }
    let mut rng = rand::thread_rng();
    let index = candidate_index.clamp(1, candidate_count);
    let start_x = 570 + rng.gen_range(0..40i32);
    let start_y = 875 + rng.gen_range(0..30i32);
    let denominator = (candidate_count - 1).max(1) as i32;
    let base_target_x = 734 + (937 - 734) * (index as i32 - 1) / denominator;
    let target_x = base_target_x + rng.gen_range(-5..5i32);
    let target_y = 655 + rng.gen_range(0..14i32);

    #[derive(Serialize)]
    struct CursorPoint {
        x: i32,
        y: i32,
    }

    let mut points = Vec::with_capacity(28);
    for _ in 0..1 + rng.gen_range(0..3) {
        points.push(CursorPoint {
            x: start_x + rng.gen_range(-2..3),
            y: start_y + rng.gen_range(-2..3),
        });
    }

    let transit_steps = 2 + rng.gen_range(0..3i32);
    let arc_x = rng.gen_range(-30..30i32);
    let arc_y = -(rng.gen_range(0..30i32) + 10);
    for i in 1..=transit_steps {
        let t = i as f64 / (transit_steps + 1) as f64;
        let center_x = (start_x + target_x) as f64 / 2.0 + arc_x as f64;
        let center_y = (start_y + target_y) as f64 / 2.0 + arc_y as f64;
        let x = (1.0 - t).powi(2) * start_x as f64
            + 2.0 * t * (1.0 - t) * center_x
            + t * t * target_x as f64;
        let y = (1.0 - t).powi(2) * start_y as f64
            + 2.0 * t * (1.0 - t) * center_y
            + t * t * target_y as f64;
        let jitter = ((1.0 - t) * 8.0) as i32 + 2;
        points.push(CursorPoint {
            x: x.round() as i32 + rng.gen_range(-jitter..=jitter),
            y: y.round() as i32 + rng.gen_range(-jitter..=jitter),
        });
    }

    let approach_steps = 4 + rng.gen_range(0..4i32);
    let previous = points.last().unwrap();
    let (previous_x, previous_y) = (previous.x, previous.y);
    for i in 1..=approach_steps {
        let t = i as f64 / approach_steps as f64;
        points.push(CursorPoint {
            x: previous_x
                + (t * (target_x - previous_x) as f64).round() as i32
                + rng.gen_range(-2..3),
            y: previous_y
                + (t * (target_y - previous_y) as f64).round() as i32
                + rng.gen_range(-2..3),
        });
    }

    for _ in 0..3 + rng.gen_range(0..5) {
        points.push(CursorPoint {
            x: target_x + rng.gen_range(-3..4),
            y: target_y + rng.gen_range(-3..4),
        });
    }
    serde_json::to_string(&points).unwrap_or_else(|_| "[]".into())
}

fn stringify_any(value: Option<&serde_json::Value>) -> String {
    match value {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(value)) => value.clone(),
        Some(serde_json::Value::Number(value)) => value.to_string(),
        Some(serde_json::Value::Bool(value)) => value.to_string(),
        Some(value) => value.to_string(),
    }
}


pub trait CaptchaV2SliderSessionAsync {
    fn domain_async(&self) -> &str;
    fn is_cancelled_async(&self) -> bool;
    fn device_json_async(&self) -> String;
    async fn captcha_request_async(
        &mut self,
        method: &str,
        values: &[(&str, &str)],
    ) -> Result<serde_json::Value, Box<dyn Error + Send + Sync>>;
    async fn perform_captcha_check_async(
        &mut self,
        session_token: &str,
        browser_fp: &str,
        hash: &str,
        answer_json: &str,
        cursor: &str,
        debug_info: &str,
    ) -> Result<SliderCheck, Box<dyn Error + Send + Sync>>;
}

pub async fn solve_slider_captcha_async<S: CaptchaV2SliderSessionAsync>(
    session: &mut S,
    session_token: &str,
    browser_fp: &str,
    hash: &str,
    settings: &str,
    debug_info: &str,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let domain = session.domain_async().to_owned();
    let values = [
        ("session_token", session_token),
        ("domain", domain.as_str()),
        ("adFp", ""),
        ("access_token", ""),
        ("captcha_settings", settings),
    ];
    let response = session
        .captcha_request_async("captchaNotRobot.getContent", &values)
        .await
        .map_err(|error| SliderError(format!("slider getContent failed: {error}")))?;
    let puzzle = parse_slider_puzzle_v2(&response)?;
    eprintln!(
        "[КАПЧА] Слайдер: сетка {}, попыток {}, перестановок {}",
        puzzle.size, puzzle.attempts, puzzle.swaps.len()
    );
    let guesses = rank_slider_guesses_v2(&puzzle.image, puzzle.size, &puzzle.swaps)?;
    let limit = min(min(puzzle.attempts, MAX_SLIDER_CHECKS), guesses.len());
    if limit == 0 {
        return Err(Box::new(SliderError("slider has no attempts available".into())));
    }
    let device_json = session.device_json_async();
    let component_values = [
        ("session_token", session_token),
        ("domain", domain.as_str()),
        ("adFp", ""),
        ("access_token", ""),
        ("browser_fp", browser_fp),
        ("device", device_json.as_str()),
    ];
    session
        .captcha_request_async("captchaNotRobot.componentDone", &component_values)
        .await
        .map_err(|error| SliderError(format!("captcha componentDone failed: {error}")))?;
    for i in 0..limit {
        if session.is_cancelled_async() {
            return Err(Box::new(SliderError("operation cancelled".into())));
        }
        let guess = &guesses[i];
        #[derive(Serialize)]
        struct Answer<'a> { value: &'a [usize] }
        let answer = serde_json::to_string(&Answer { value: &guess.swaps })?;
        let cursor = build_slider_cursor_v2(guess.index, guesses.len());
        let check = session.perform_captcha_check_async(
            session_token, browser_fp, hash, &answer, &cursor, debug_info
        ).await?;
        if check.status.eq_ignore_ascii_case("ok") {
            if check.success_token.is_empty() {
                return Err(Box::new(SliderError("captcha success token not found".into())));
            }
            return Ok(check.success_token);
        }
        if check.status.eq_ignore_ascii_case("error_limit") {
            return Err(Box::new(SliderError("captcha session rate limit reached".into())));
        }
        if i + 1 < limit {
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(rand::thread_rng().gen_range(350..650));
            loop {
                if session.is_cancelled_async() {
                    return Err(Box::new(SliderError("operation cancelled".into())));
                }
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                tokio::time::sleep(min(remaining, Duration::from_millis(10))).await;
            }
        }
    }
    Err(Box::new(SliderError("slider guesses exhausted".into())))
}
