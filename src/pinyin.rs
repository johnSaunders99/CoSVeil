//! Toneless Mandarin syllables (v/ü keyboard spelling). Whole-token segmentation,
//! not a substring test. Use the minimum syllable count to avoid splitting a single
//! syllable such as "xiang" into "xi" + "ang".
use once_cell::sync::Lazy;
use std::collections::HashSet;

static SYLLABLES: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    "
a ai an ang ao e ei en eng er o ou
ba bai ban bang bao bei ben beng bi bian biao bie bin bing bo bu
pa pai pan pang pao pei pen peng pi pian piao pie pin ping po pou pu
ma mai man mang mao me mei men meng mi mian miao mie min ming miu mo mou mu
fa fan fang fei fen feng fo fou fu
da dai dan dang dao de dei den deng di dia dian diao die ding diu dong dou du duan dui dun duo
ta tai tan tang tao te teng ti tian tiao tie ting tong tou tu tuan tui tun tuo
na nai nan nang nao ne nei nen neng ni nian niang niao nie nin ning niu nong nou nu nuan nuo nv nve
la lai lan lang lao le lei leng li lia lian liang liao lie lin ling liu long lou lu luan lun luo lv lve
ga gai gan gang gao ge gei gen geng gong gou gu gua guai guan guang gui gun guo
ka kai kan kang kao ke ken keng kong kou ku kua kuai kuan kuang kui kun kuo
ha hai han hang hao he hei hen heng hong hou hu hua huai huan huang hui hun huo
ji jia jian jiang jiao jie jin jing jiong jiu ju juan jue jun
qi qia qian qiang qiao qie qin qing qiong qiu qu quan que qun
xi xia xian xiang xiao xie xin xing xiong xiu xu xuan xue xun
zha zhai zhan zhang zhao zhe zhei zhen zheng zhi zhong zhou zhu zhua zhuai zhuan zhuang zhui zhun zhuo
cha chai chan chang chao che chen cheng chi chong chou chu chua chuai chuan chuang chui chun chuo
sha shai shan shang shao she shei shen sheng shi shou shu shua shuai shuan shuang shui shun shuo
ran rang rao re ren reng ri rong rou ru rua ruan rui run ruo
za zai zan zang zao ze zei zen zeng zi zong zou zu zuan zui zun zuo
ca cai can cang cao ce cen ceng ci cong cou cu cuan cui cun cuo
sa sai san sang sao se sen seng si song sou su suan sui sun suo
ya yan yang yao ye yi yin ying yo yong you yu yuan yue yun
wa wai wan wang wei wen weng wo wu".split_whitespace().collect()
});

pub(crate) fn segmented(word: &str) -> bool {
    // Exclude established loanwords; allow only specific short enterprise terms.
    if matches!(
        word,
        "kanban"
            | "mocha"
            | "manga"
            | "bento"
            | "salsa"
            | "samba"
            | "tango"
            | "tempo"
            | "panda"
            | "koala"
            | "piano"
            | "banjo"
            | "kiosk"
    ) {
        return false;
    }
    if matches!(word, "kehu" | "yewu" | "kefu" | "yuqi" | "fawu" | "mima") {
        return true;
    }
    if !(5..=48).contains(&word.len()) || !word.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    let mut counts = vec![usize::MAX; word.len() + 1];
    counts[0] = 0;
    for i in 0..word.len() {
        if counts[i] == usize::MAX {
            continue;
        }
        for j in i + 1..=(i + 6).min(word.len()) {
            if SYLLABLES.contains(&word[i..j]) {
                counts[j] = counts[j].min(counts[i] + 1);
            }
        }
    }
    (2..usize::MAX).contains(&counts[word.len()])
}

#[cfg(test)]
mod tests {
    use super::segmented;

    #[test]
    fn whole_syllables_not_substrings_or_alternative_splits() {
        for term in "fengkong duizhang shenpi kehu yewu kefu fapiao kucun hetong feiyong zichan shuiwu jijin daikuan jifen qudao wuliu fukuan tuikuan yuqi hegui shenji fawu renshi kaoqin jixiao baoxiao caigou quanyi shuju guize jiekou jiaose mima jiami tuomin".split_whitespace() {
            assert!(segmented(term), "{}", term);
        }
        for term in [
            "xiang", "guang", "shuang", "xzhifu", "gong9zi", "ledger", "batch", "kanban", "mocha",
            "manga", "bento", "salsa", "samba", "tango", "tempo", "panda", "koala", "piano",
            "banjo", "kiosk",
        ] {
            assert!(!segmented(term), "{}", term);
        }
    }
}
