use image::{DynamicImage, GenericImageView, Rgba};
use rand::Rng;
use serde::Serialize;
use std::cmp::min;
use std::error::Error;
use std::fmt;
use std::thread;
use std::time::Duration;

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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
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
    fn captcha_request(&mut self, method: &str, values: &[(&str, &str)]) -> Result<serde_json::Value, Box<dyn Error>>;
    fn perform_captcha_check(
        &mut self, session_token: &str, browser_fp: &str, hash: &str,
        answer_json: &str, cursor: &str, debug_info: &str,
    ) -> Result<SliderCheck, Box<dyn Error>>;
}

pub fn solve_slider_captcha<S: CaptchaV2SliderSession>(
    session: &mut S, session_token: &str, browser_fp: &str, hash: &str,
    settings: &str, debug_info: &str,
) -> Result<String, Box<dyn Error>> {
    let domain = session.domain().to_owned();
    let values = [
        ("session_token", session_token), ("domain", domain.as_str()),
        ("adFp", ""), ("access_token", ""), ("captcha_settings", settings),
    ];
    let raw = session.captcha_request("captchaNotRobot.getContent", &values)
        .map_err(|e| SliderError(format!("slider getContent failed: {e}")))?;
    let puzzle = parse_slider_puzzle_v2(&raw)?;
    eprintln!("[КАПЧА] Слайдер: сетка {}, попыток {}, перестановок {}", puzzle.size, puzzle.attempts, puzzle.swaps.len());
    let guesses = rank_slider_guesses_v2(&puzzle.image, puzzle.size, &puzzle.swaps)?;
    let limit = min(min(puzzle.attempts, MAX_SLIDER_CHECKS), guesses.len());
    if limit == 0 { return Err(Box::new(SliderError("slider has no attempts available".into()))); }
    eprintln!("[КАПЧА] Слайдер: вариантов {}, проверю {}", guesses.len(), limit);

    let device = session.device_json();
    let component_values = [
        ("session_token", session_token), ("domain", domain.as_str()),
        ("adFp", ""), ("access_token", ""), ("browser_fp", browser_fp),
        ("device", device.as_str()),
    ];
    session.captcha_request("captchaNotRobot.componentDone", &component_values)
        .map_err(|e| SliderError(format!("captcha componentDone failed: {e}")))?;

    for (i, guess) in guesses.iter().take(limit).enumerate() {
        eprintln!("[КАПЧА] Слайдер: попытка {}/{} (вариант #{})", i + 1, limit, guess.index);
        #[derive(Serialize)]
        struct Answer<'a> { value: &'a [usize] }
        let answer = serde_json::to_string(&Answer { value: &guess.swaps })?;
        let cursor = build_slider_cursor_v2(guess.index, guesses.len());
        let check = session.perform_captcha_check(
            session_token, browser_fp, hash, &answer, &cursor, debug_info,
        )?;
        if check.status.eq_ignore_ascii_case("ok") {
            if check.success_token.is_empty() {
                return Err(Box::new(SliderError("captcha success token not found".into())));
            }
            eprintln!("[КАПЧА] Слайдер принят с попытки {}", i + 1);
            return Ok(check.success_token);
        }
        if check.status.eq_ignore_ascii_case("error_limit") {
            return Err(Box::new(SliderError("captcha session rate limit reached".into())));
        }
        if i + 1 < limit {
            let delay = 350 + rand::thread_rng().gen_range(0..300);
            for _ in 0..delay / 25 {
                if session.is_cancelled() { return Err(Box::new(SliderError("operation cancelled".into()))); }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    Err(Box::new(SliderError("slider guesses exhausted".into())))
}

pub fn parse_slider_puzzle_v2(raw: &serde_json::Value) -> Result<SliderPuzzleV2, SliderError> {
    let resp = raw.get("response").and_then(|v| v.as_object())
        .ok_or_else(|| SliderError(format!("invalid slider content response: {raw}")))?;
    let status = stringify_any(resp.get("status"));
    if !status.eq_ignore_ascii_case("ok") {
        if status.eq_ignore_ascii_case("error") || status.eq_ignore_ascii_case("error_limit") {
            return Err(SliderError("captcha session rate limit reached".into()));
        }
        return Err(SliderError(format!("slider getContent status: {status}")));
    }
    let raw_image = stringify_any(resp.get("image"));
    if raw_image.is_empty() { return Err(SliderError("slider image missing".into())); }
    let raw_steps = resp.get("steps").and_then(|v| v.as_array())
        .ok_or_else(|| SliderError("slider steps missing".into()))?;
    let mut steps = Vec::with_capacity(raw_steps.len());
    for item in raw_steps {
        let n = item.as_i64().or_else(|| item.as_str().and_then(|s| s.trim().parse().ok()))
            .ok_or_else(|| SliderError(format!("invalid numeric value: {item}")))?;
        steps.push(n as isize);
    }
    let (size, swaps, attempts) = split_slider_steps_v2(&steps)?;
    use base64::Engine;
    let data = base64::engine::general_purpose::STANDARD.decode(raw_image)
        .map_err(|e| SliderError(format!("decode slider image: {e}")))?;
    let image = image::load_from_memory(&data)
        .map_err(|e| SliderError(format!("decode slider image: {e}")))?;
    Ok(SliderPuzzleV2 { image, size, swaps, attempts })
}

pub fn split_slider_steps_v2(steps: &[isize]) -> Result<(usize, Vec<usize>, usize), SliderError> {
    if steps.len() < 3 { return Err(SliderError("slider steps payload too short".into())); }
    if steps[0] <= 0 { return Err(SliderError(format!("invalid slider size: {}", steps[0]))); }
    let size = steps[0] as usize;
    let mut tail = steps[1..].to_vec();
    let mut attempts = 4usize;
    if tail.len() % 2 != 0 {
        attempts = tail.pop().unwrap() as usize;
        eprintln!("[КАПЧА] Слайдер: в данных лишний хвост, попыток {attempts}");
    }
    if attempts == 0 { attempts = 4; }
    if tail.is_empty() || tail.len() % 2 != 0 {
        return Err(SliderError("invalid slider swap payload".into()));
    }
    if tail.iter().any(|&v| v < 0) { return Err(SliderError("invalid slider swap payload".into())); }
    Ok((size, tail.into_iter().map(|v| v as usize).collect(), attempts))
}

pub fn rank_slider_guesses_v2(img: &DynamicImage, grid_size: usize, swaps: &[usize]) -> Result<Vec<SliderGuessV2>, SliderError> {
    let candidate_count = swaps.len() / 2;
    if candidate_count == 0 { return Err(SliderError("slider has no candidates".into())); }
    let mut guesses = Vec::with_capacity(candidate_count);
    for idx in 1..=candidate_count {
        let active = active_swaps_for_index_v2(swaps, idx);
        let mapping = apply_slider_swaps_v2(grid_size, &active)?;
        let mut guess = SliderGuessV2 { index: idx, swaps: active, ..Default::default() };
        guess.score_luma = seam_score_luma_v2(img, grid_size, &mapping);
        guesses.push(guess);
    }
    let mut luma_order = guesses.clone();
    luma_order.sort_by(|a,b| a.score_luma.cmp(&b.score_luma).then(a.index.cmp(&b.index)));
    let luma_rank: std::collections::HashMap<usize,usize> =
        luma_order.iter().enumerate().map(|(r,g)|(g.index,r)).collect();
    let stage2_count = min(candidate_count, 12);
    let stage2: std::collections::HashSet<usize> =
        luma_order.iter().take(stage2_count).map(|g|g.index).collect();
    for g in guesses.iter_mut().filter(|g| stage2.contains(&g.index)) {
        let mapping = apply_slider_swaps_v2(grid_size, &g.swaps)?;
        (g.score_rgb, g.score_text) = seam_score_rgb_text_v2(img, grid_size, &mapping);
    }
    let mut rgb_order: Vec<_> = guesses.iter().filter(|g|stage2.contains(&g.index)).cloned().collect();
    rgb_order.sort_by(|a,b|a.score_rgb.cmp(&b.score_rgb).then(a.index.cmp(&b.index)));
    let rgb_rank: std::collections::HashMap<usize,usize> = rgb_order.iter().enumerate().map(|(r,g)|(g.index,r)).collect();
    let mut text_order: Vec<_> = guesses.iter().filter(|g|stage2.contains(&g.index)).cloned().collect();
    text_order.sort_by(|a,b|a.score_text.total_cmp(&b.score_text).then(a.index.cmp(&b.index)));
    let text_rank: std::collections::HashMap<usize,usize> = text_order.iter().enumerate().map(|(r,g)|(g.index,r)).collect();
    for g in &mut guesses {
        g.consensus_rank = *luma_rank.get(&g.index).unwrap_or(&0);
        if stage2.contains(&g.index) {
            g.consensus_rank += rgb_rank[&g.index] + text_rank[&g.index];
        } else {
            g.consensus_rank += candidate_count;
        }
        g.score = g.consensus_rank as i64;
    }
    guesses.sort_by(|a,b|a.consensus_rank.cmp(&b.consensus_rank)
        .then(a.score_luma.cmp(&b.score_luma)).then(a.index.cmp(&b.index)));
    Ok(guesses)
}

pub fn active_swaps_for_index_v2(swaps: &[usize], index: usize) -> Vec<usize> {
    if index == 0 { return Vec::new(); }
    swaps[..min(index.saturating_mul(2), swaps.len())].to_vec()
}

pub fn apply_slider_swaps_v2(grid_size: usize, swaps: &[usize]) -> Result<Vec<usize>, SliderError> {
    let tile_count = grid_size.saturating_mul(grid_size);
    if tile_count == 0 { return Err(SliderError(format!("invalid slider tile count: {tile_count}"))); }
    if swaps.len() % 2 != 0 { return Err(SliderError(format!("invalid slider swaps length: {}", swaps.len()))); }
    let mut mapping: Vec<usize> = (0..tile_count).collect();
    for pair in swaps.chunks_exact(2) {
        let (left,right) = (pair[0],pair[1]);
        if left >= tile_count || right >= tile_count {
            return Err(SliderError(format!("slider step out of range: {left},{right}")));
        }
        mapping.swap(left,right);
    }
    Ok(mapping)
}

fn tile_rect(bounds: (u32,u32), grid: usize, index: usize) -> (u32,u32,u32,u32) {
    let (w,h) = bounds;
    let col=index%grid; let row=index/grid;
    (col as u32*w/grid as u32,row as u32*h/grid as u32,
     (col+1) as u32*w/grid as u32,(row+1) as u32*h/grid as u32)
}
fn sample_color(img:&DynamicImage,dst:(u32,u32,u32,u32),src:(u32,u32,u32,u32),x:u32,y:u32)->Rgba<u8>{
    let dw=(dst.2-dst.0).max(1); let dh=(dst.3-dst.1).max(1);
    let sx=src.0+(x-dst.0)*(src.2-src.0)/dw;
    let sy=src.1+(y-dst.1)*(src.3-src.1)/dh;
    img.get_pixel(sx,sy)
}
fn luma(c:Rgba<u8>)->u8 { ((299*c[0] as u32+587*c[1] as u32+114*c[2] as u32)/1000) as u8 }
fn pixel_diff(a:Rgba<u8>,b:Rgba<u8>)->i64 {
    (a[0] as i64-b[0] as i64).abs()+(a[1] as i64-b[1] as i64).abs()+(a[2] as i64-b[2] as i64).abs()
}

pub fn seam_score_luma_v2(img:&DynamicImage,grid:usize,mapping:&[usize])->i64 {
    let (w,h)=img.dimensions(); let mut score=0i64;
    for row in 0..grid { for col in 0..grid.saturating_sub(1) {
        let li=row*grid+col; let ri=li+1;
        let ld=tile_rect((w,h),grid,li); let rd=tile_rect((w,h),grid,ri);
        let ls=tile_rect((w,h),grid,mapping[li]); let rs=tile_rect((w,h),grid,mapping[ri]);
        for y in 0..min(ld.3-ld.1,rd.3-rd.1) {
            let a=luma(sample_color(img,ld,ls,ld.2-1,ld.1+y));
            let b=luma(sample_color(img,rd,rs,rd.0,rd.1+y));
            score+=(a as i64-b as i64).abs();
        }
    }}
    for row in 0..grid.saturating_sub(1) { for col in 0..grid {
        let ti=row*grid+col; let bi=(row+1)*grid+col;
        let td=tile_rect((w,h),grid,ti); let bd=tile_rect((w,h),grid,bi);
        let ts=tile_rect((w,h),grid,mapping[ti]); let bs=tile_rect((w,h),grid,mapping[bi]);
        for x in 0..min(td.2-td.0,bd.2-bd.0) {
            let a=luma(sample_color(img,td,ts,td.0+x,td.3-1));
            let b=luma(sample_color(img,bd,bs,bd.0+x,bd.1));
            score+=(a as i64-b as i64).abs();
        }
    }}
    score
}

pub fn seam_score_rgb_text_v2(img:&DynamicImage,grid:usize,mapping:&[usize])->(i64,f64) {
    let (w,h)=img.dimensions(); let height=h as f64;
    let centers=[height*0.2,height*0.5,height*0.8]; let sigma=(height*0.14).max(1.0);
    let weight=|y:u32| { let d=centers.iter().map(|c|(y as f64-*c).abs()).fold(f64::INFINITY,f64::min); 1.0+3.0*(-d*d/(2.0*sigma*sigma)).exp() };
    let (mut rgb,mut text)=(0i64,0.0f64);
    for row in 0..grid { for col in 0..grid.saturating_sub(1) {
        let li=row*grid+col; let ri=li+1;
        let ld=tile_rect((w,h),grid,li); let rd=tile_rect((w,h),grid,ri);
        let ls=tile_rect((w,h),grid,mapping[li]); let rs=tile_rect((w,h),grid,mapping[ri]);
        for y in 0..min(ld.3-ld.1,rd.3-rd.1) {
            let yy=ld.1+y; let a=sample_color(img,ld,ls,ld.2-1,yy); let b=sample_color(img,rd,rs,rd.0,yy);
            rgb+=pixel_diff(a,b); text+=weight(yy)*(a[2] as f64-b[2] as f64).abs();
        }
    }}
    for row in 0..grid.saturating_sub(1) { for col in 0..grid {
        let ti=row*grid+col; let bi=(row+1)*grid+col;
        let td=tile_rect((w,h),grid,ti); let bd=tile_rect((w,h),grid,bi);
        let ts=tile_rect((w,h),grid, mapping[ti]); let bs=tile_rect((w,h),grid,mapping[bi]);
        for x in 0..min(td.2-td.0,bd.2-bd.0) {
            let xx=td.0+x; let a=sample_color(img,td,ts,xx,td.3-1); let b=sample_color(img,bd,bs,xx,bd.1);
            rgb+=pixel_diff(a,b); text+=0.65*(a[2] as f64-b[2] as f64).abs();
        }
    }}
    (rgb,text)
}

pub fn build_slider_cursor_v2(candidate_index:usize,candidate_count:usize)->String {
    if candidate_count==0 { return "[]".into(); }
    let mut rng=rand::thread_rng();
    let index=candidate_index.clamp(1,candidate_count);
    let start_x=570+rng.gen_range(0..40i32); let start_y=875+rng.gen_range(0..30i32);
    let denom=(candidate_count-1).max(1) as i32;
    let base=734+(937-734)*(index as i32-1)/denom;
    let target_x=base+rng.gen_range(-5..5); let target_y=655+rng.gen_range(0..14i32);
    #[derive(Serialize)] struct Point { x:i32,y:i32 }
    let mut points=Vec::with_capacity(28);
    for _ in 0..1+rng.gen_range(0..3) {
        points.push(Point{x:start_x+rng.gen_range(-2..3),y:start_y+rng.gen_range(-2..3)});
    }
    let transit=2+rng.gen_range(0..3i32); let arc_x=rng.gen_range(-30..30i32); let arc_y=-(rng.gen_range(0..30i32)+10);
    for i in 1..=transit {
        let t=i as f64/(transit+1) as f64;
        let cx=(start_x+target_x) as f64/2.0+arc_x as f64;
        let cy=(start_y+target_y) as f64/2.0+arc_y as f64;
        let bx=(1.0-t).powi(2)*start_x as f64+2.0*t*(1.0-t)*cx+t*t*target_x as f64;
        let by=(1.0-t).powi(2)*start_y as f64+2.0*t*(1.0-t)*cy+t*t*target_y as f64;
        let jitter=((1.0-t)*8.0) as i32+2;
        points.push(Point{x:bx.round() as i32+rng.gen_range(-jitter..=jitter),y:by.round() as i32+rng.gen_range(-jitter..=jitter)});
    }
    let approach=4+rng.gen_range(0..4i32); let prev=points.last().unwrap();
    let (px,py)=(prev.x,prev.y);
    for i in 1..=approach {
        let t=i as f64/approach as f64;
        points.push(Point{x:px+(t*(target_x-px) as f64).round() as i32+rng.gen_range(-2..3),
            y:py+(t*(target_y-py) as f64).round() as i32+rng.gen_range(-2..3)});
    }
    for _ in 0..3+rng.gen_range(0..5) {
        points.push(Point{x:target_x+rng.gen_range(-3..4),y:target_y+rng.gen_range(-3..4)});
    }
    serde_json::to_string(&points).unwrap_or_else(|_|"[]".into())
}

fn stringify_any(value:Option<&serde_json::Value>)->String {
    match value {
        None|Some(serde_json::Value::Null)=>String::new(),
        Some(serde_json::Value::String(s))=>s.clone(),
        Some(serde_json::Value::Number(n))=>n.to_string(),
        Some(serde_json::Value::Bool(b))=>b.to_string(),
        Some(v)=>v.to_string(),
    }
}
